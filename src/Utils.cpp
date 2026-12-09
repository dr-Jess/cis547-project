#include "Utils.h"

#include "generic_analysis/DataflowAnalysis.h"

const char *WHITESPACES = " \t\n\r";
const size_t VARIABLE_PADDED_LEN = 8;

template <typename V, typename K, class Map, class DefaultConstructor>
V getOrDefault(const Map *M, const K &Key, DefaultConstructor Default) {
  const auto It = M->find(Key);
  if (It == M->end())
    return Default();

  return It->second;
}

namespace dataflow {



// Domain::Element extractFromValue(const Value *Val) {
//   if (dyn_cast<UndefValue>(Val)) {
//     return Domain::MaybeZero;
//   } else if (auto ConstVal = dyn_cast<ConstantData>(Val)) {
//     return (ConstVal->isZeroValue() ? Domain::Zero : Domain::NonZero);
//   }
//   return Domain::Uninit;
// }
/*
Domain *getOrExtract(const Memory *Mem, const Value *Val) {
  return getOrDefault<Domain *>(
      Mem, variable(Val), [&V = Val] { return new Domain(extractFromValue(V)); });
}*/

// void printMemory(const Memory *Mem) {
//   for (auto Iter = Mem->begin(), End = Mem->end(); Iter != End; ++Iter) {
//     errs() << "    [ " << Iter->first << " |-> " << *Iter->second << " ]\n";
//   }
//   if (Mem->empty()) {
//     errs() << "\n";
//   }
// }

// void printInstructionTransfer(
//     Instruction *Inst, const Memory *InMem, const Memory *OutMem) {
//   auto InState = getOrExtract(InMem, Inst);
//   auto OutState = getOrExtract(OutMem, Inst);
//
//   errs() << variable(Inst) << ":\t[ " << *InState << " --> " << *OutState << " ]\n";
// }

// void printMap(Function &F,
//     std::map<Instruction *, Memory *> &InMap,
//     std::map<Instruction *, Memory *> &OutMap) {
//   errs() << "Dataflow Analysis Results:\n";
//   for (inst_iterator Iter = inst_begin(F), E = inst_end(F); Iter != E; ++Iter) {
//     auto Inst = &(*Iter);
//     errs() << "Instruction: " << *Inst << "\n";
//     errs() << "In set: \n";
//     auto InMem = InMap[Inst];
//     printMemory(InMem);
//     errs() << "Out set: \n";
//     auto OutMem = OutMap[Inst];
//     printMemory(OutMem);
//     errs() << "\n";
//   }
// }

}  // namespace dataflow
