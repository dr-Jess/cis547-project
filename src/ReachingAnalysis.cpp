#include "ReachingAnalysis.h"
#include "DataflowAnalysis.h"
#include "misc_utils.h"
#include <llvm/IR/Instructions.h>
#include <llvm/Support/Casting.h>

void PointerReachingAnalysis::setup(Function* F) {
    // TODO: IMPLEMENT
}


// create new malloc'ed empty data
ReachingMap* PointerReachingAnalysis::emptyData() {
    return new ReachingMap();
}

// make a copy of data
ReachingMap* PointerReachingAnalysis::copyData(ReachingMap* data) {
    return new ReachingMap(*data);
}

bool instrSetEqual(std::set<std::pair<std::string, Instruction*>>& data1, std::set<std::pair<std::string, Instruction*>>& data2) {
    if (data1.size() == data2.size()) {
        for (auto& i : data1) {
            if (!mapContains(data2, i)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

bool PointerReachingAnalysis::dataEquals(ReachingMap* data1, ReachingMap* data2) {
    if (data1->size() == data2->size()) {
        for (auto& i : *data1) {
            if (!mapContains(*data2, i.first)) {
                return false;
            } else if (!instrSetEqual(i.second, data2->at(i.first))) {
                return false;
            }
        }
        return true;
    }
    return false;
}

// join `toJoin` into `joiner` IN PLACE
void PointerReachingAnalysis::join(ReachingMap* joiner, ReachingMap* toJoin) {
    for (auto& p : *toJoin) {
        (*joiner)[p.first].insert(p.second.begin(), p.second.end());
    }
}

std::string instructionSetToStr(std::set<std::pair<std::string, Instruction*>> data) {
    std::string outStr = "{ ";
    bool start = true;
    for (auto& i : data) {
        if (!start) {
            outStr.append(", ");
        }
        start = false;
        outStr.push_back('(');
        outStr.append(i.first);
        outStr.append(", ");
        outStr.append(variableId(i.second));
        outStr.append(")");
    }
    outStr.append(" }");
    return outStr;
}

// output representation of data to a string
std::string PointerReachingAnalysis::dataToStr(ReachingMap* data) {
    std::string outStr = "{ ";
    bool start = true;
    for (auto& i : *data) {
        if (!start) {
            outStr.append(", \n\t");
        }
        start = false;
        outStr.append(i.first);
        outStr.append(": ");
        outStr.append(instructionSetToStr(i.second));
    }
    outStr.append(" }");
    return outStr;
}

// transfer function for a specific instruction
ReachingMap* PointerReachingAnalysis::transfer(Instruction* I, ReachingMap* In) {
    ReachingMap* outMap = copyData(In);

    // if alloca is used, create a new
    if (auto Alloca = llvm::dyn_cast<llvm::AllocaInst>(I)) {
        (*outMap)[variableId(I)].insert(std::pair(addressId(Alloca), I));
    } else if (auto Call = llvm::dyn_cast<llvm::CallInst>(I)) {
        auto func_name = Call->getCalledFunction()->getName().str();
        if (func_name == "malloc") {
            (*outMap)[variableId(I)].insert(std::pair(addressId(Call), I));
        }
    } else if (auto Store = llvm::dyn_cast<llvm::StoreInst>(I)) {
        Value* Ptr = Store->getPointerOperand();
        Value* Value = Store->getValueOperand();
        auto setForVal = (*In)[variableId(Value)];
        // entry for variableId(Ptr) should always be 0 or 1
        if ((*In)[variableId(Ptr)].size() == 1) {
            auto& p = *(*In)[variableId(Ptr)].begin();
            auto& ptr_val_points_to = (*In)[p.first];
            if (ptr_val_points_to.size() <= 1) {
                (*outMap)[p.first] = std::set(setForVal);
            } else if (ptr_val_points_to.size() > 1) {
                (*outMap)[p.first].insert(setForVal.begin(), setForVal.end());
            }
        }
    } else if (auto Load = llvm::dyn_cast<llvm::LoadInst>(I)) {
        Value* Ptr = Load->getPointerOperand();
        std::set<std::pair<std::string, Instruction*>> outSet = std::set<std::pair<std::string, Instruction*>>();
        for (auto p : (*In)[variableId(Ptr)]) {
            auto curr_set = (*In)[p.first];
            outSet.insert(curr_set.begin(), curr_set.end());
        }
        (*outMap)[variableId(I)] = std::set(outSet);
    } else if (auto Cast = llvm::dyn_cast<llvm::CastInst>(I)) {
        if (Cast->getSrcTy()->isPointerTy() && Cast->getDestTy()->isPointerTy()) {
            (*outMap)[variableId(I)] = std::set((*In)[variableId(Cast->getOperand(0))]);
        }
    } else {
        // set current register definition as unique
        auto selfSet = std::set<std::pair<std::string, Instruction*>>();
        selfSet.insert(std::pair(variableId(I), I));
        outMap->insert_or_assign(variableId(I), std::move(selfSet));
    }
    return outMap;
}
