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

const char *WHITESPACES = " \t\n\r";
const size_t VARIABLE_PADDED_LEN = 8;

std::string variableId(const Value *Val) {
    std::string Code;
    llvm::raw_string_ostream SS(Code);
    Val->print(SS);
    Code.erase(0, Code.find_first_not_of(WHITESPACES));
    auto RetVal = Code.substr(0, Code.find_first_of(WHITESPACES));
    if (RetVal == "ret" || RetVal == "br" || RetVal == "store") {
        return Code;
    }
    if (RetVal == "i1" || RetVal == "i8" || RetVal == "i32" || RetVal == "i64") {
        RetVal = Code;
    }
    for (auto i = RetVal.size(); i < VARIABLE_PADDED_LEN; i++) {
        RetVal += " ";
    }
    return RetVal;
}

std::string addressId(const Value *Val) {
    std::string Code;
    llvm::raw_string_ostream SS(Code);
    Val->print(SS);
    Code.erase(0, Code.find_first_not_of(WHITESPACES));
    Code = "@(" + Code + ")";
    return Code;
}
