#include "DivZeroAnalysis.h"
#include "Utils.h"

namespace dataflow {

/**
 * @brief Is the given instruction a user input?
 *
 * @param Inst The instruction to check.
 * @return true If it is a user input, false otherwise.
 */
bool isInput(Instruction *Inst) {
  if (auto Call = dyn_cast<CallInst>(Inst)) {
    if (auto Fun = Call->getCalledFunction()) {
      return (Fun->getName().equals("getchar") || Fun->getName().equals("fgetc"));
    }
  }
  return false;
}

/**
 * Evaluate a PHINode to get its Domain.
 *
 * @param Phi PHINode to evaluate
 * @param InMem InMemory of Phi
 * @return Domain of Phi
 */
Domain *eval(PHINode *Phi, const Memory *InMem) {
  if (auto ConstantVal = Phi->hasConstantValue()) {
    return new Domain(extractFromValue(ConstantVal));
  }

  Domain *Joined = new Domain(Domain::Uninit);

  for (unsigned int i = 0; i < Phi->getNumIncomingValues(); i++) {
    auto Dom = getOrExtract(InMem, Phi->getIncomingValue(i));
    Joined = Domain::join(Joined, Dom);
  }
  return Joined;
}

/**
 * @brief Evaluate the +, -, * and / BinaryOperator instructions
 * using the Domain of its operands and return the Domain of the result.
 *
 * @param BinOp BinaryOperator to evaluate
 * @param InMem InMemory of BinOp
 * @return Domain of BinOp
 */
Domain *eval(BinaryOperator *BinOp, const Memory *InMem) {
  /**
   * TODO: Write your code here that evaluates +, -, * and /
   * based on the Domains of the operands.
   */
  Domain *L = getOrExtract(InMem, BinOp->getOperand(0));
  Domain *R = getOrExtract(InMem, BinOp->getOperand(1));
  switch (BinOp->getOpcode()) {
    case Instruction::Add:
      return Domain::add(L, R);
    case Instruction::Sub:
      return Domain::sub(L, R);
    case Instruction::Mul:
      return Domain::mul(L, R);
    case Instruction::SDiv:
    case Instruction::UDiv:
      return Domain::div(L, R);
    default:
      // Other binary operators are not modeled precisely.
      if (L->Value == Domain::Uninit || R->Value == Domain::Uninit)
        return new Domain(Domain::Uninit);
      return new Domain(Domain::MaybeZero);
  }
}

/**
 * @brief Evaluate Cast instructions.
 *
 * @param Cast Cast instruction to evaluate
 * @param InMem InMemory of Instruction
 * @return Domain of Cast
 */
Domain *eval(CastInst *Cast, const Memory *InMem) {
  /**
   * TODO: Write your code here to evaluate Cast instruction.
   */
  // Integer casts (zext, sext, trunc, ...) preserve zero-ness of the operand.
  return new Domain(*getOrExtract(InMem, Cast->getOperand(0)));
}

/**
 * @brief Evaluate the ==, !=, <, <=, >=, and > Comparision operators using
 * the Domain of its operands to compute the Domain of the result.
 *
 * @param Cmp Comparision instruction to evaluate
 * @param InMem InMemory of Cmp
 * @return Domain of Cmp
 */
Domain *eval(CmpInst *Cmp, const Memory *InMem) {
  /**
   * TODO: Write your code here that evaluates:
   * ==, !=, <, <=, >=, and > based on the Domains of the operands.
   *
   * NOTE: There is a lot of scope for refining this, but you can just return
   * MaybeZero for comparisons other than equality.
   */
  Domain *L = getOrExtract(InMem, Cmp->getOperand(0));
  Domain *R = getOrExtract(InMem, Cmp->getOperand(1));
  auto LV = L->Value, RV = R->Value;

  if (LV == Domain::Uninit || RV == Domain::Uninit)
    return new Domain(Domain::Uninit);

  bool BothZero = LV == Domain::Zero && RV == Domain::Zero;
  bool ZeroAndNonZero = (LV == Domain::Zero && RV == Domain::NonZero) ||
                        (LV == Domain::NonZero && RV == Domain::Zero);

  switch (Cmp->getPredicate()) {
    case CmpInst::ICMP_EQ:
      if (BothZero)
        return new Domain(Domain::NonZero);  // true
      if (ZeroAndNonZero)
        return new Domain(Domain::Zero);  // false
      return new Domain(Domain::MaybeZero);
    case CmpInst::ICMP_NE:
      if (BothZero)
        return new Domain(Domain::Zero);  // false
      if (ZeroAndNonZero)
        return new Domain(Domain::NonZero);  // true
      return new Domain(Domain::MaybeZero);
    case CmpInst::ICMP_SLT:
    case CmpInst::ICMP_SGT:
    case CmpInst::ICMP_ULT:
    case CmpInst::ICMP_UGT:
      if (BothZero)
        return new Domain(Domain::Zero);  // 0 < 0 is false
      return new Domain(Domain::MaybeZero);
    case CmpInst::ICMP_SLE:
    case CmpInst::ICMP_SGE:
    case CmpInst::ICMP_ULE:
    case CmpInst::ICMP_UGE:
      if (BothZero)
        return new Domain(Domain::NonZero);  // 0 <= 0 is true
      return new Domain(Domain::MaybeZero);
    default:
      return new Domain(Domain::MaybeZero);
  }
}

void DivZeroAnalysis::transfer(Instruction *Inst,
    const Memory *In,
    Memory &NOut,
    PointerAnalysis *PA,
    SetVector<Value *> PointerSet) {
  if (isInput(Inst)) {
    // The instruction is a user controlled input, it can have any value.
    NOut[variable(Inst)] = new Domain(Domain::MaybeZero);
  } else if (auto Phi = dyn_cast<PHINode>(Inst)) {
    // Evaluate PHI node
    NOut[variable(Phi)] = eval(Phi, In);
  } else if (auto BinOp = dyn_cast<BinaryOperator>(Inst)) {
    // Evaluate BinaryOperator
    NOut[variable(BinOp)] = eval(BinOp, In);
  } else if (auto Cast = dyn_cast<CastInst>(Inst)) {
    // Evaluate Cast instruction
    NOut[variable(Cast)] = eval(Cast, In);
  } else if (auto Cmp = dyn_cast<CmpInst>(Inst)) {
    // Evaluate Comparision instruction
    NOut[variable(Cmp)] = eval(Cmp, In);
  } else if (auto Alloca = dyn_cast<AllocaInst>(Inst)) {
    // Do nothing here.
  } else if (auto Store = dyn_cast<StoreInst>(Inst)) {
    Value *Val = Store->getValueOperand();
    Value *Ptr = Store->getPointerOperand();
    if (Val->getType()->isIntegerTy()) {
      std::string PtrName = variable(Ptr);
      Domain *D = getOrExtract(In, Val);

      // Join the stored value with the abstract values of all may-aliases.
      Domain *Joined = new Domain(*D);
      for (Value *P : PointerSet) {
        std::string Other = variable(P);
        if (Other != PtrName && PA->alias(PtrName, Other))
          Joined = Domain::join(Joined, getOrExtract(In, P));
      }

      // The current assignment gets the stored value; all may-aliased
      // assignments get the joined value.
      NOut[PtrName] = new Domain(*D);
      for (Value *P : PointerSet) {
        std::string Other = variable(P);
        if (Other != PtrName && PA->alias(PtrName, Other))
          NOut[Other] = Joined;
      }
    }
  } else if (auto Load = dyn_cast<LoadInst>(Inst)) {
    // If the memory map already contains the pointer operand, propagate its
    // abstract value to the loaded variable. Otherwise leave the loaded
    // variable as is: stores keep the entries of all may-aliased pointers
    // (including this one) in sync.
    std::string PtrName = variable(Load->getPointerOperand());
    auto It = In->find(PtrName);
    if (It != In->end())
      NOut[variable(Load)] = new Domain(*It->second);
  } else if (auto Branch = dyn_cast<BranchInst>(Inst)) {
    // Analysis is flow-insensitive, so do nothing here.
  } else if (auto Call = dyn_cast<CallInst>(Inst)) {
    // Calls are not analyzed inter-procedurally: an integer return value
    // may be anything.
    if (Call->getType()->isIntegerTy())
      NOut[variable(Call)] = new Domain(Domain::MaybeZero);
  } else if (auto Return = dyn_cast<ReturnInst>(Inst)) {
    // Analysis is intra-procedural, so do nothing here.
  } else {
    errs() << "Unhandled instruction: " << *Inst << "\n";
  }
}

}  // namespace dataflow
