#include "DataflowAnalysis.h"

std::vector<Instruction *> getPredecessors(Instruction *Inst)  {
    std::vector<Instruction *> Ret;
    auto Block = Inst->getParent();
    for (auto Iter = Block->rbegin(), End = Block->rend(); Iter != End; ++Iter) {
        if (&(*Iter) == Inst) {
            ++Iter;
            if (Iter != End) {
                Ret.push_back(&(*Iter));
                return Ret;
            }
            for (auto Pre = llvm::pred_begin(Block), BE = pred_end(Block); Pre != BE; ++Pre) {
                Ret.push_back(&(*((*Pre)->rbegin())));
            }
            return Ret;
        }
    }
    return Ret;
}

std::vector<Instruction *> getSuccessors(Instruction *Inst) {
    std::vector<Instruction *> Ret;
    auto Block = Inst->getParent();
    for (auto Iter = Block->begin(), End = Block->end(); Iter != End; ++Iter) {
        if (&(*Iter) == Inst) {
            ++Iter;
            if (Iter != End) {
                Ret.push_back(&(*Iter));
                return Ret;
            }
            for (auto Succ = succ_begin(Block), BS = succ_end(Block); Succ != BS; ++Succ) {
                Ret.push_back(&(*((*Succ)->begin())));
            }
            return Ret;
        }
    }
    return Ret;
}
