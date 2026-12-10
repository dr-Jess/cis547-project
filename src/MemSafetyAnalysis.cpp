#include "MemSafetyAnalysis.h"

#include "llvm/IR/CFG.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/CommandLine.h"

#include <deque>
#include <set>

namespace dataflow {

static cl::opt<std::string> PtaMode("ms-pta",
    cl::desc("Pointer analysis: fs (field-sensitive) or fi (field-insensitive)"),
    cl::init("fs"));
static cl::opt<bool> ReportMay("ms-report-may",
    cl::desc("Also report bugs that may happen (conf=may)"),
    cl::init(true));
static cl::opt<bool> Cautious("ms-cautious",
    cl::desc("Assume calls to defined functions, and callers, may free what any free "
             "in the module may release (more conf=may reports)"),
    cl::init(false));
static cl::opt<bool> Debug("ms-debug",
    cl::desc("Print the memory model and the exit state of each function"),
    cl::init(false));

//===----------------------------------------------------------------------===//
// Transfer and check rules
//===----------------------------------------------------------------------===//

std::vector<MemSafetyAnalysis::Access> MemSafetyAnalysis::accesses(const Instruction &I) {
  if (auto *Load = dyn_cast<LoadInst>(&I))
    return {{Load->getPointerOperand(), false}};
  // Only the address is used: storing a dangling pointer is not a use.
  if (auto *Store = dyn_cast<StoreInst>(&I))
    return {{Store->getPointerOperand(), false}};

  auto *CB = dyn_cast<CallBase>(&I);
  if (!CB)
    return {};

  std::vector<Access> Result;
  auto AllPointerArgs = [&] {
    for (const Value *Arg : CB->args())
      if (Arg->getType()->isPointerTy())
        Result.push_back({Arg, false});
  };

  switch (classifyCall(*CB)) {
    case MemCallKind::Free:
    case MemCallKind::Realloc:
      return {{CB->getArgOperand(0), true}};
    case MemCallKind::Alloc:
      return {};
    case MemCallKind::Copy:
    case MemCallKind::ReturnsArg0:
      AllPointerArgs();
      return Result;
    case MemCallKind::None:
      break;
  }

  if (isa<MemIntrinsic>(CB)) {  // llvm.memset (memcpy/memmove are Copy)
    AllPointerArgs();
    return Result;
  }
  // An external function (printLine, strlen, ...) is assumed to read through
  // its pointer arguments. Defined functions are not analysed across calls.
  const Function *F = getCalledFunction(*CB);
  if (F && F->isDeclaration() && !F->isIntrinsic())
    AllPointerArgs();
  return Result;
}

/// The functions defined in the module that CB may call: its static target,
/// or the functions its function pointer may point to.
static std::vector<const Function *> definedCallees(
    const CallBase &CB, const MemoryModel &MM) {
  std::vector<const Function *> Result;
  if (const Function *F = getCalledFunction(CB)) {
    if (!F->isDeclaration())
      Result.push_back(F);
    return Result;
  }
  for (const AbsLoc &L : MM.pointsTo(CB.getCalledOperand()))
    if (L.Obj->Kind == ObjKind::Function)
      if (auto *F = dyn_cast_or_null<Function>(L.Obj->Site))
        if (!F->isDeclaration())
          Result.push_back(F);
  return Result;
}

/// Weak free of every object in Objs: Live (or unknown) becomes MaybeFreed,
/// Freed stays Freed.
static void weakFree(HeapState &H, const std::set<const MemObject *, ObjLess> &Objs) {
  LocSet Targets;
  for (const MemObject *O : Objs)
    Targets.insert({O, kAnyOffset});  // kAnyOffset: never a strong update
  H.onFree(Targets);
}

void MemSafetyAnalysis::summarize(Module &M, const MemoryModel &MM) {
  std::map<const Function *, std::set<const Function *>> Callees;
  for (Function &F : M) {
    if (F.isDeclaration())
      continue;
    ObjSet &Mine = MayFree[&F];
    for (Instruction &I : instructions(F)) {
      auto *CB = dyn_cast<CallBase>(&I);
      if (!CB)
        continue;
      MemCallKind Kind = classifyCall(*CB);
      if (Kind == MemCallKind::Free || Kind == MemCallKind::Realloc) {
        LocSet Targets = MM.pointsTo(CB->getArgOperand(0));
        for (const MemObject *O : HeapState::freeCandidates(Targets)) {
          Mine.insert(O);
          FreedAnywhere.insert(O);
        }
      } else if (Kind == MemCallKind::None) {
        for (const Function *G : definedCallees(*CB, MM))
          Callees[&F].insert(G);
      }
    }
  }
  // Propagate up the call graph until nothing changes (handles recursion).
  for (bool Changed = true; Changed;) {
    Changed = false;
    for (auto &[F, Gs] : Callees)
      for (const Function *G : Gs)
        for (const MemObject *O : MayFree[G])
          Changed |= MayFree[F].insert(O).second;
  }
}

void MemSafetyAnalysis::transfer(
    const Instruction &I, HeapState &H, const MemoryModel &MM) const {
  auto *CB = dyn_cast<CallBase>(&I);
  if (!CB)
    return;
  switch (classifyCall(*CB)) {
    case MemCallKind::Alloc:
      H.onAlloc(MM.objectFor(CB));
      break;
    case MemCallKind::Realloc:
      H.onFree(MM.pointsTo(CB->getArgOperand(0)));
      H.onAlloc(MM.objectFor(CB));
      break;
    case MemCallKind::Free:
      H.onFree(MM.pointsTo(CB->getArgOperand(0)));
      break;
    case MemCallKind::None:
      if (Cautious) {
        ObjSet Freed;
        for (const Function *G : definedCallees(*CB, MM)) {
          auto It = MayFree.find(G);
          if (It != MayFree.end())
            Freed.insert(It->second.begin(), It->second.end());
        }
        if (!Freed.empty())
          weakFree(H, Freed);
      }
      break;
    default:
      break;
  }
}

void MemSafetyAnalysis::check(
    const Instruction &I, const HeapState &H, const MemoryModel &MM) {
  for (const Access &A : accesses(I)) {
    LocSet Pts = MM.pointsTo(A.Ptr);
    auto Objs = A.IsFree ? HeapState::freeCandidates(Pts) : MM.objectsOf(A.Ptr);
    if (Objs.empty())
      continue;

    // must: every object the pointer may refer to is freed.
    // may: at least one of them may be freed.
    bool Any = false, All = true;
    for (const MemObject *O : Objs) {
      Any |= H.mayBeFreed(O);
      All &= H.mustBeFreed(O);
    }
    if (!Any || (!All && !ReportMay))
      continue;

    std::string Loc = "?:0";
    if (const DebugLoc &DL = I.getDebugLoc())
      Loc = DL->getFilename().str() + ":" + std::to_string(DL.getLine());
    outs() << "BUG " << (A.IsFree ? "CWE-415 double-free " : "CWE-416 use-after-free ")
           << Loc << " fn=" << I.getFunction()->getName()
           << " conf=" << (All ? "must" : "may") << "\n";
    return;  // one report per instruction
  }
}

//===----------------------------------------------------------------------===//
// Chaotic iteration
//===----------------------------------------------------------------------===//

HeapState MemSafetyAnalysis::flowIn(const BasicBlock &B) const {
  // The entry block has no predecessors in LLVM IR.
  HeapState In = B.isEntryBlock() ? EntryState : HeapState();
  for (const BasicBlock *P : predecessors(&B)) {
    auto It = OutMap.find(P);
    if (It != OutMap.end())
      In.joinWith(It->second);
  }
  return In;
}

void MemSafetyAnalysis::analyze(Function &F, const MemoryModel &MM) {
  OutMap.clear();
  EntryState = HeapState();
  if (Cautious && F.getName() != "main") {
    // A caller may have freed anything, except the objects F allocates
    // itself: those do not exist yet when F starts.
    ObjSet Entry;
    for (const MemObject *O : FreedAnywhere) {
      auto *Site = dyn_cast_or_null<Instruction>(O->Site);
      if (!Site || Site->getFunction() != &F)
        Entry.insert(O);
    }
    weakFree(EntryState, Entry);
  }

  std::deque<const BasicBlock *> WorkList;
  std::set<const BasicBlock *> InWorkList;
  for (BasicBlock &B : F) {
    WorkList.push_back(&B);
    InWorkList.insert(&B);
  }

  while (!WorkList.empty()) {
    const BasicBlock *B = WorkList.front();
    WorkList.pop_front();
    InWorkList.erase(B);

    HeapState H = flowIn(*B);
    for (const Instruction &I : *B)
      transfer(I, H, MM);

    // The lattice has finite height, so this terminates.
    HeapState &Out = OutMap[B];
    if (H == Out)
      continue;
    Out = std::move(H);
    for (const BasicBlock *S : successors(B))
      if (InWorkList.insert(S).second)
        WorkList.push_back(S);
  }

  // Check each instruction against the state just before it.
  for (BasicBlock &B : F) {
    HeapState H = flowIn(B);
    for (Instruction &I : B) {
      check(I, H, MM);
      transfer(I, H, MM);
    }
  }

  if (Debug) {
    errs() << F.getName() << " exit state: ";
    HeapState Exit;
    for (BasicBlock &B : F)
      if (succ_empty(&B))
        Exit.joinWith(OutMap[&B]);
    Exit.print(errs());
    errs() << "\n";
  }
}

PreservedAnalyses MemSafetyAnalysis::run(Module &M, ModuleAnalysisManager &AM) {
  MemoryModel MM(M, PtaMode != "fi");
  if (Debug)
    MM.print(errs());
  if (Cautious)
    summarize(M, MM);

  for (Function &F : M)
    if (!F.isDeclaration())
      analyze(F, MM);
  return PreservedAnalyses::all();
}

}  // namespace dataflow

//===----------------------------------------------------------------------===//
// Pass registration
//===----------------------------------------------------------------------===//

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "memsafety", "1.0.0", [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                    ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name == "memsafety") {
                    MPM.addPass(dataflow::MemSafetyAnalysis());
                    return true;
                  }
                  return false;
                });
          }};
}
