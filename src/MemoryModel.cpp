#include "MemoryModel.h"

#include "llvm/ADT/SCCIterator.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"

namespace dataflow {

//===----------------------------------------------------------------------===//
// Printing
//===----------------------------------------------------------------------===//

raw_ostream &operator<<(raw_ostream &OS, const AbsLoc &L) {
  OS << L.Obj->Name;
  if (L.isAnyOffset())
    OS << "+?";
  else
    OS << "+" << L.Off;
  return OS;
}

raw_ostream &operator<<(raw_ostream &OS, const LocSet &S) {
  OS << "{ ";
  for (auto &L : S)
    OS << L << "; ";
  return OS << "}";
}

//===----------------------------------------------------------------------===//
// Library call classification
//===----------------------------------------------------------------------===//

const Function *getCalledFunction(const CallBase &CB) {
  // Also through aliases: clang emits C++ complete-object constructors and
  // destructors (C1/D1) as aliases of the base-object ones (C2/D2).
  return dyn_cast<Function>(CB.getCalledOperand()->stripPointerCastsAndAliases());
}

MemCallKind classifyCall(const CallBase &CB) {
  if (isa<MemTransferInst>(CB))
    return MemCallKind::Copy;
  const Function *F = getCalledFunction(CB);
  if (!F || !F->isDeclaration())
    return MemCallKind::None;
  StringRef N = F->getName();

  if (N == "malloc" || N == "calloc" || N == "valloc" || N == "aligned_alloc" ||
      N == "strdup" || N == "strndup" || N == "wcsdup" ||
      N.startswith("_Znw") || N.startswith("_Zna"))  // operator new / new[]
    return MemCallKind::Alloc;
  if (N == "realloc")
    return MemCallKind::Realloc;
  if (N == "free" || N.startswith("_ZdlPv") ||
      N.startswith("_ZdaPv"))  // operator delete / delete[]
    return MemCallKind::Free;
  if (N == "memcpy" || N == "memmove" || N == "wmemcpy" || N == "wmemmove")
    return MemCallKind::Copy;
  if (N == "strcpy" || N == "strncpy" || N == "strcat" || N == "strncat" ||
      N == "wcscpy" || N == "wcsncpy" || N == "wcscat" || N == "wcsncat" ||
      N == "memset" || N == "wmemset")
    return MemCallKind::ReturnsArg0;
  return MemCallKind::None;
}

/// The number of bytes a memcpy-like call copies, if constant.
static std::optional<uint64_t> copySize(const CallBase &CB) {
  const Function *F = getCalledFunction(CB);
  bool Bytes = isa<MemTransferInst>(CB) ||
               (F && (F->getName() == "memcpy" || F->getName() == "memmove"));
  if (!Bytes || CB.arg_size() < 3)
    return std::nullopt;
  if (auto *C = dyn_cast<ConstantInt>(CB.getArgOperand(2)))
    return C->getZExtValue();
  return std::nullopt;
}

/// The size of the block an allocator call returns, if constant.
static std::optional<uint64_t> allocSize(const CallBase &CB) {
  const Function *F = getCalledFunction(CB);
  if (!F)
    return std::nullopt;
  StringRef N = F->getName();
  auto Arg = [&](unsigned I) -> std::optional<uint64_t> {
    if (I < CB.arg_size())
      if (auto *C = dyn_cast<ConstantInt>(CB.getArgOperand(I)))
        return C->getZExtValue();
    return std::nullopt;
  };
  if (N == "malloc" || N == "valloc" || N.startswith("_Znw") || N.startswith("_Zna"))
    return Arg(0);
  if (N == "aligned_alloc" || N == "realloc")
    return Arg(1);
  if (N == "calloc") {
    auto A = Arg(0), B = Arg(1);
    if (A && B)
      return *A * *B;
  }
  return std::nullopt;
}

//===----------------------------------------------------------------------===//
// Objects
//===----------------------------------------------------------------------===//

MemObject *MemoryModel::createObject(ObjKind Kind,
    const Value *Site,
    std::optional<uint64_t> Size,
    bool Summary,
    std::string Name) {
  auto Obj = std::make_unique<MemObject>();
  Obj->ID = Objects.size();
  Obj->Kind = Kind;
  Obj->Site = Site;
  Obj->Size = Size;
  Obj->Summary = Summary;
  Obj->Name = "#" + std::to_string(Obj->ID) + ":" + Name;
  MemObject *Raw = Obj.get();
  Objects.push_back(std::move(Obj));
  if (Site)
    SiteToObj[Site] = Raw;
  return Raw;
}

std::string MemoryModel::describeSite(const Value *Site) const {
  std::string S;
  raw_string_ostream OS(S);
  if (auto *I = dyn_cast<Instruction>(Site)) {
    if (auto *CB = dyn_cast<CallBase>(I)) {
      const Function *F = getCalledFunction(*CB);
      OS << (F ? F->getName() : "call");
    } else if (I->hasName()) {
      OS << I->getName();
    } else {
      OS << I->getOpcodeName();
    }
    OS << "@" << I->getFunction()->getName();
    if (const DebugLoc &DL = I->getDebugLoc())
      OS << ":" << DL.getLine();
  } else if (auto *A = dyn_cast<Argument>(Site)) {
    OS << A->getParent()->getName() << ".";
    if (A->hasName())
      OS << A->getName();
    else
      OS << "arg" << A->getArgNo();
  } else {
    OS << Site->getName();
  }
  return OS.str();
}

bool MemoryModel::inCycle(const Instruction &I) {
  const Function *F = I.getFunction();
  auto It = CycleBlocks.find(F);
  if (It == CycleBlocks.end()) {
    std::set<const BasicBlock *> Blocks;
    for (auto SCC = scc_begin(F); !SCC.isAtEnd(); ++SCC)
      if (SCC.hasCycle())
        Blocks.insert(SCC->begin(), SCC->end());
    It = CycleBlocks.try_emplace(F, std::move(Blocks)).first;
  }
  return It->second.count(I.getParent());
}

MemObject *MemoryModel::getOrCreateStackObject(const AllocaInst &AI) {
  auto It = SiteToObj.find(&AI);
  if (It != SiteToObj.end())
    return It->second;
  std::optional<uint64_t> Size;
  if (auto Bits = AI.getAllocationSizeInBits(DL))
    if (!Bits->isScalable())
      Size = Bits->getFixedSize() / 8;
  return createObject(
      ObjKind::Stack, &AI, Size, inCycle(AI), "stack:" + describeSite(&AI));
}

MemObject *MemoryModel::getOrCreateHeapObject(const CallBase &CB) {
  auto It = SiteToObj.find(&CB);
  if (It != SiteToObj.end())
    return It->second;
  return createObject(
      ObjKind::Heap, &CB, allocSize(CB), inCycle(CB), "heap:" + describeSite(&CB));
}

const MemObject *MemoryModel::objectFor(const Value *Site) const {
  auto It = SiteToObj.find(Site);
  return It == SiteToObj.end() ? nullptr : It->second;
}

//===----------------------------------------------------------------------===//
// Locations
//===----------------------------------------------------------------------===//

AbsLoc MemoryModel::shift(AbsLoc L, std::optional<int64_t> Delta) const {
  if (!FieldSensitive || L.isAnyOffset())
    return L;
  int64_t New;
  if (!Delta || __builtin_add_overflow(L.Off, *Delta, &New))
    return {L.Obj, kAnyOffset};
  // A pointer one past the end is legal, so allow Off == Size.
  bool InBounds = L.Obj->Size ? (New >= 0 && (uint64_t)New <= *L.Obj->Size)
                              : (New >= -kMaxOffset && New <= kMaxOffset);
  return {L.Obj, InBounds ? New : kAnyOffset};
}

std::optional<int64_t> MemoryModel::constantOffset(const GEPOperator &GEP) const {
  APInt Off(DL.getIndexTypeSizeInBits(GEP.getType()), 0);
  if (!GEP.accumulateConstantOffset(DL, Off) || Off.getMinSignedBits() > 64)
    return std::nullopt;
  return Off.getSExtValue();
}

LocSet MemoryModel::gepPts(const GEPOperator &GEP) const {
  LocSet Result;
  auto Delta = constantOffset(GEP);
  for (auto &L : pointsTo(GEP.getPointerOperand()))
    Result.insert(shift(L, Delta));
  return Result;
}

LocSet MemoryModel::pointsTo(const Value *V) const {
  auto It = VarPts.find(V);
  if (It != VarPts.end())
    return It->second;
  // Constants are evaluated on demand: they do not depend on the fixpoint.
  if (isa<GlobalValue>(V)) {
    if (auto *Obj = objectFor(V))
      return {AbsLoc{Obj, 0}};
    return {};
  }
  if (auto *CE = dyn_cast<ConstantExpr>(V)) {
    if (auto *GEP = dyn_cast<GEPOperator>(CE))
      return gepPts(*GEP);
    switch (CE->getOpcode()) {
      case Instruction::BitCast:
      case Instruction::AddrSpaceCast:
        return pointsTo(CE->getOperand(0));
      case Instruction::IntToPtr:
        return {AbsLoc{UnknownObj, kAnyOffset}};
      default:
        return {};
    }
  }
  return {};
}

std::set<const MemObject *, ObjLess> MemoryModel::objectsOf(const Value *V) const {
  std::set<const MemObject *, ObjLess> Result;
  for (auto &L : pointsTo(V))
    Result.insert(L.Obj);
  return Result;
}

bool MemoryModel::mayAlias(const Value *A, const Value *B) const {
  LocSet SA = pointsTo(A);
  for (auto &LB : pointsTo(B))
    for (auto &LA : SA)
      if (LA.Obj == LB.Obj && (LA.Off == LB.Off || LA.isAnyOffset() || LB.isAnyOffset()))
        return true;
  return false;
}

//===----------------------------------------------------------------------===//
// Constraints
//===----------------------------------------------------------------------===//

void MemoryModel::add(LocSet &Dst, const AbsLoc &L) {
  if (Dst.insert(L).second)
    Changed = true;
}

void MemoryModel::addAll(LocSet &Dst, const LocSet &Src) {
  for (auto &L : Src)
    add(Dst, L);
}

void MemoryModel::store(const AbsLoc &Dst, const LocSet &Vals) {
  if (Vals.empty())
    return;
  addAll(Cells[Dst], Vals);
}

LocSet MemoryModel::load(const AbsLoc &Src) const {
  LocSet Result;
  if (Src.isAnyOffset()) {
    // Could read any cell of the object. kAnyOffset is the smallest offset,
    // so the object's cells start at (Obj, kAnyOffset).
    for (auto It = Cells.lower_bound(Src); It != Cells.end() && It->first.Obj == Src.Obj;
         ++It)
      Result.insert(It->second.begin(), It->second.end());
    return Result;
  }
  for (const AbsLoc &L : {Src, AbsLoc{Src.Obj, kAnyOffset}}) {
    auto It = Cells.find(L);
    if (It != Cells.end())
      Result.insert(It->second.begin(), It->second.end());
  }
  return Result;
}

LocSet MemoryModel::contents(const AbsLoc &L) const {
  return load(L);
}

void MemoryModel::copy(const AbsLoc &Dst, const AbsLoc &Src, std::optional<uint64_t> N) {
  // Snapshot the source cells: Dst and Src may be the same object.
  std::vector<std::pair<int64_t, LocSet>> SrcCells;
  for (auto It = Cells.lower_bound(AbsLoc{Src.Obj, kAnyOffset});
       It != Cells.end() && It->first.Obj == Src.Obj;
       ++It)
    SrcCells.emplace_back(It->first.Off, It->second);

  for (auto &[K, Vals] : SrcCells) {
    if (K == kAnyOffset || Src.isAnyOffset() || Dst.isAnyOffset()) {
      // We cannot tell where the contents land.
      store(AbsLoc{Dst.Obj, kAnyOffset}, Vals);
      continue;
    }
    if (K < Src.Off || (N && (uint64_t)(K - Src.Off) >= *N))
      continue;
    store(shift(Dst, K - Src.Off), Vals);
  }
}

//===----------------------------------------------------------------------===//
// Transfer functions
//===----------------------------------------------------------------------===//

void MemoryModel::initGlobal(const MemObject *Obj, const Constant *C, int64_t Off) {
  if (C->getType()->isPointerTy()) {
    if (!isa<ConstantPointerNull>(C) && !isa<UndefValue>(C))
      store(shift(AbsLoc{Obj, 0}, Off), pointsTo(C));
  } else if (auto *CS = dyn_cast<ConstantStruct>(C)) {
    const StructLayout *SL = DL.getStructLayout(CS->getType());
    for (unsigned I = 0; I < CS->getNumOperands(); ++I)
      initGlobal(Obj, CS->getOperand(I), Off + SL->getElementOffset(I));
  } else if (auto *CA = dyn_cast<ConstantArray>(C)) {
    uint64_t Elem = DL.getTypeAllocSize(CA->getType()->getElementType());
    for (unsigned I = 0; I < CA->getNumOperands(); ++I)
      initGlobal(Obj, CA->getOperand(I), Off + I * Elem);
  }
}

void MemoryModel::initGlobals() {
  for (Function &F : M)
    createObject(ObjKind::Function, &F, std::nullopt, false, "fn:" + F.getName().str());
  for (GlobalVariable &G : M.globals()) {
    std::optional<uint64_t> Size;
    if (G.getValueType()->isSized())
      Size = DL.getTypeAllocSize(G.getValueType());
    createObject(ObjKind::Global, &G, Size, false, "global:" + G.getName().str());
  }
  // Initializers may refer to any global, so create all objects first.
  for (GlobalVariable &G : M.globals())
    if (G.hasInitializer())
      initGlobal(SiteToObj[&G], G.getInitializer(), 0);
}

void MemoryModel::initEntryArguments() {
  // A function nothing in the module calls (bad(), good(), main()) is an
  // entry point: its pointer arguments point to unknown, distinct memory.
  for (Function &F : M) {
    if (F.isDeclaration() || !F.use_empty())
      continue;
    for (Argument &A : F.args())
      if (A.getType()->isPointerTy()) {
        auto *Obj = createObject(
            ObjKind::Unknown, &A, std::nullopt, false, "arg:" + describeSite(&A));
        add(VarPts[&A], AbsLoc{Obj, 0});
      }
  }
}

void MemoryModel::bindCall(CallBase &CB, const Function &Callee) {
  unsigned N = std::min<unsigned>(CB.arg_size(), Callee.arg_size());
  for (unsigned I = 0; I < N; ++I) {
    const Argument *Param = Callee.getArg(I);
    if (!Param->getType()->isPointerTy())
      continue;
    LocSet S = pointsTo(CB.getArgOperand(I));
    addAll(VarPts[Param], S);
  }
  if (CB.getType()->isPointerTy()) {
    auto It = RetPts.find(&Callee);
    if (It != RetPts.end()) {
      LocSet S = It->second;
      addAll(VarPts[&CB], S);
    }
  }
}

void MemoryModel::transferCall(CallBase &CB) {
  AbsLoc Unknown{UnknownObj, kAnyOffset};
  bool RetPtr = CB.getType()->isPointerTy();

  switch (classifyCall(CB)) {
    case MemCallKind::Alloc:
      add(VarPts[&CB], AbsLoc{getOrCreateHeapObject(CB), 0});
      return;
    case MemCallKind::Realloc: {
      AbsLoc New{getOrCreateHeapObject(CB), 0};
      add(VarPts[&CB], New);
      for (auto &Old : pointsTo(CB.getArgOperand(0)))
        copy(New, Old, std::nullopt);
      return;
    }
    case MemCallKind::Free:
      return;
    case MemCallKind::Copy: {
      LocSet Dsts = pointsTo(CB.getArgOperand(0));
      LocSet Srcs = pointsTo(CB.getArgOperand(1));
      auto N = copySize(CB);
      for (auto &D : Dsts)
        for (auto &S : Srcs)
          copy(D, S, N);
      if (RetPtr)
        addAll(VarPts[&CB], Dsts);
      return;
    }
    case MemCallKind::ReturnsArg0:
      if (RetPtr) {
        LocSet S = pointsTo(CB.getArgOperand(0));
        addAll(VarPts[&CB], S);
      }
      return;
    case MemCallKind::None:
      break;
  }

  if (const Function *F = getCalledFunction(CB)) {
    if (F->isIntrinsic())
      return;
    if (!F->isDeclaration())
      bindCall(CB, *F);
    else if (RetPtr)
      add(VarPts[&CB], Unknown);
    return;
  }

  // Indirect call: resolve through the points-to set of the callee operand.
  bool Resolved = false;
  for (auto &L : pointsTo(CB.getCalledOperand())) {
    if (L.Obj->Kind != ObjKind::Function)
      continue;
    auto *Callee = cast<Function>(L.Obj->Site);
    if (Callee->isDeclaration())
      continue;
    bindCall(CB, *Callee);
    Resolved = true;
  }
  if (!Resolved && RetPtr)
    add(VarPts[&CB], Unknown);
}

void MemoryModel::transfer(Instruction &I) {
  if (auto *AI = dyn_cast<AllocaInst>(&I)) {
    add(VarPts[AI], AbsLoc{getOrCreateStackObject(*AI), 0});
  } else if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
    if (GEP->getType()->isPointerTy()) {
      LocSet S = gepPts(*cast<GEPOperator>(GEP));
      addAll(VarPts[GEP], S);
    }
  } else if (isa<BitCastInst>(I) || isa<AddrSpaceCastInst>(I)) {
    if (I.getType()->isPointerTy()) {
      LocSet S = pointsTo(I.getOperand(0));
      addAll(VarPts[&I], S);
    }
  } else if (isa<IntToPtrInst>(I)) {
    add(VarPts[&I], AbsLoc{UnknownObj, kAnyOffset});
  } else if (auto *Phi = dyn_cast<PHINode>(&I)) {
    if (Phi->getType()->isPointerTy())
      for (Value *In : Phi->incoming_values()) {
        LocSet S = pointsTo(In);
        addAll(VarPts[Phi], S);
      }
  } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
    if (Sel->getType()->isPointerTy())
      for (Value *In : {Sel->getTrueValue(), Sel->getFalseValue()}) {
        LocSet S = pointsTo(In);
        addAll(VarPts[Sel], S);
      }
  } else if (auto *Load = dyn_cast<LoadInst>(&I)) {
    if (Load->getType()->isPointerTy()) {
      LocSet S;
      for (auto &L : pointsTo(Load->getPointerOperand())) {
        LocSet C = load(L);
        S.insert(C.begin(), C.end());
      }
      addAll(VarPts[Load], S);
    }
  } else if (auto *Store = dyn_cast<StoreInst>(&I)) {
    if (Store->getValueOperand()->getType()->isPointerTy()) {
      LocSet Vals = pointsTo(Store->getValueOperand());
      for (auto &L : pointsTo(Store->getPointerOperand()))
        store(L, Vals);
    }
  } else if (auto *Ret = dyn_cast<ReturnInst>(&I)) {
    if (Value *RV = Ret->getReturnValue())
      if (RV->getType()->isPointerTy()) {
        LocSet S = pointsTo(RV);
        addAll(RetPts[I.getFunction()], S);
      }
  } else if (auto *CB = dyn_cast<CallBase>(&I)) {
    transferCall(*CB);
  }
}

MemoryModel::MemoryModel(Module &M, bool FieldSensitive)
    : M(M), DL(M.getDataLayout()), FieldSensitive(FieldSensitive) {
  UnknownObj = createObject(ObjKind::Unknown, nullptr, std::nullopt, true, "unknown");
  initGlobals();
  initEntryArguments();

  // Naive Andersen fixpoint: apply every constraint until nothing changes.
  // Points-to sets only grow and offsets are bounded, so this terminates.
  do {
    Changed = false;
    for (Function &F : M)
      for (BasicBlock &BB : F)
        for (Instruction &I : BB)
          transfer(I);
  } while (Changed);
}

void MemoryModel::print(raw_ostream &OS) const {
  OS << "Memory model (" << (FieldSensitive ? "field-sensitive" : "field-insensitive")
     << "):\n  Objects:\n";
  for (auto &Obj : Objects) {
    if (Obj->Kind == ObjKind::Function)
      continue;
    OS << "    " << Obj->Name;
    if (Obj->Size)
      OS << " size=" << *Obj->Size;
    if (Obj->Summary)
      OS << " summary";
    OS << "\n";
  }

  OS << "  Points-to:\n";
  auto PrintVar = [&](const Value *V) {
    auto It = VarPts.find(V);
    if (It == VarPts.end() || It->second.empty())
      return;
    OS << "    ";
    V->printAsOperand(OS, false);
    OS << " -> " << It->second << "\n";
  };
  for (Function &F : M) {
    if (F.isDeclaration())
      continue;
    OS << "   " << F.getName() << ":\n";
    for (Argument &A : F.args())
      PrintVar(&A);
    for (BasicBlock &BB : F)
      for (Instruction &I : BB)
        PrintVar(&I);
  }

  OS << "  Cells:\n";
  for (auto &[L, S] : Cells)
    if (!S.empty())
      OS << "    " << L << " -> " << S << "\n";
}

}  // namespace dataflow
