#include "ReachingAnalysis.h"
#include "DataflowAnalysis.h"
#include "misc_utils.h"
#include <llvm-14/llvm/IR/Constants.h>
#include <llvm/IR/Instructions.h>
#include <llvm/Support/Casting.h>
#include <cstdint>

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

template<typename T>
bool instrSetEqual(std::set<T>& data1, std::set<T>& data2) {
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
            } else if (i.second != (data2->at(i.first))) {
                return false;
            }
        }
        return true;
    }
    return false;
}

void joinTheData(ReachingAnalysisValueType* joiner, ReachingAnalysisValueType* joinFrom) {
    // NO OTHER CASES SHOULD HAPPEN
    if (joiner->isPointer() && joinFrom->isPointer()) {
        joiner->getAsPointer().value()->insert(joinFrom->getAsPointer().value()->begin(), joinFrom->getAsPointer().value()->end());
    } else if (joiner->isValue() && joinFrom->isValue()) {
        joiner->getAsValue().value()->insert(joinFrom->getAsValue().value()->begin(), joinFrom->getAsValue().value()->end());
    }
}

// join `toJoin` into `joiner` IN PLACE
void PointerReachingAnalysis::join(ReachingMap* joiner, ReachingMap* toJoin) {
    for (auto& p : *toJoin) {
        if (!joiner->contains(p.first)) {
            joiner->insert_or_assign(p.first, ReachingAnalysisValueType(p.second));
        } else {
            auto joiner_data = &joiner->at(p.first);
            joinTheData(joiner_data, &p.second);
        }
    }
}

std::string instructionSetToStr(ReachingAnalysisValueType data) {
    if (data.isPointer()) {
        std::string outStr = "{ ";
        bool start = true;
        for (auto& i : *data.getAsPointer().value()) {
            if (!start) {
                outStr.append(", ");
            }
            start = false;
            outStr.append(i);
        }
        outStr.append(" }");
        return outStr;
    } else {
        std::string outStr = "{ ";
        bool start = true;
        for (auto& i : *data.getAsValue().value()) {
            if (!start) {
                outStr.append(", ");
            }
            start = false;
            outStr.append(variableId(i));
        }
        outStr.append(" }");
        return outStr;
    }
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
        outStr.append(data->at(i.first).isPointer() ? " <Pointer>" : " <Value>");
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
        outMap->insert_or_assign(variableId(I), ReachingAnalysisValueType::Pointer(std::set{addressId(I)}));
        if (Alloca->getAllocatedType()->isArrayTy()) {
            auto type_size = Alloca->getAllocationSizeInBits(I->getModule()->getDataLayout());
            if (type_size.hasValue()) {
                auto c = type_size.getValue().getKnownMinSize() / 8;
                ptr_bound.insert_or_assign(addressId(I), c);
                llvm::errs() << variableId(I) <<" ALLOCA ARRAY WITH BOUND: " << c << "\n";
            }
        }
    } else if (auto Call = llvm::dyn_cast<llvm::CallInst>(I)) {
        auto func_name = Call->getCalledFunction()->getName().str();
        if (func_name == "malloc") {
            auto size_bytes = Call->getOperand(0);
            if (auto Constant = llvm::dyn_cast<llvm::ConstantInt>(size_bytes)) {
                ptr_bound.insert_or_assign(addressId(I), Constant->getZExtValue());
            }
            // FOR NOW, ONLY DEALING WITH CONSTANTS
//             else {
//                 if (In->contains(variableId(size_bytes))) {
//                     auto& reachingVals = In->at(variableId(size_bytes));
//                     if (reachingVals.isValue()) {
//                         auto val_set = reachingVals.getAsValue().value();
//
//                     }
//                 }
//             }
            outMap->insert_or_assign(variableId(I), ReachingAnalysisValueType::Pointer(std::set{addressId(I)}));
        }
    } else if (auto Store = llvm::dyn_cast<llvm::StoreInst>(I)) {
        Value* Ptr = Store->getPointerOperand();
        Value* Value = Store->getValueOperand();
        if (auto Const = llvm::dyn_cast<llvm::ConstantInt>(Value)) {
            auto x = std::set<llvm::Value*>();
            x.insert(Const);
            auto setForVal = ReachingAnalysisValueType::Value(x);
            // entry for variableId(Ptr) should always be 0 or 1
            auto ptr_set = In->contains(variableId(Ptr)) ? In->at(variableId(Ptr)) : ReachingAnalysisValueType::Pointer(std::set<std::string>());
            if (ptr_set.isPointer() && ptr_set.getAsPointer().value()->size() == 1) {
                auto p_set = ptr_set.getAsPointer().value();
                auto& p = *p_set->begin();
                outMap->insert_or_assign(p, ReachingAnalysisValueType(setForVal));
            } else if (ptr_set.isPointer()){
                for (auto& p : *ptr_set.getAsPointer().value()) {
                    if (!outMap->contains(p)) {
                        outMap->insert_or_assign(p, ReachingAnalysisValueType(setForVal));
                    } else {
                        auto p_val = &outMap->at(p);
                        joinTheData(p_val, &setForVal);
                    }
                }
            }
        }else if (In->contains(variableId(Value))) {
            auto& setForVal = In->at(variableId(Value));
            // entry for variableId(Ptr) should always be 0 or 1
            auto ptr_set = In->contains(variableId(Ptr)) ? In->at(variableId(Ptr)) : ReachingAnalysisValueType::Pointer(std::set<std::string>());
            if (ptr_set.isPointer() && ptr_set.getAsPointer().value()->size() == 1) {
                auto p_set = ptr_set.getAsPointer().value();
                auto& p = *p_set->begin();
                (*outMap).insert_or_assign(p, ReachingAnalysisValueType(setForVal));
            } else if (ptr_set.isPointer()){
                for (auto& p : *ptr_set.getAsPointer().value()) {
                    if (!outMap->contains(p)) {
                        outMap->insert_or_assign(p, ReachingAnalysisValueType(setForVal));
                    } else {
                        auto p_val = &outMap->at(p);
                        joinTheData(p_val, &setForVal);
                    }
                }
            }
        }
    } else if (auto Load = llvm::dyn_cast<llvm::LoadInst>(I)) {
        Value* Ptr = Load->getPointerOperand();
        if (In->contains(variableId(Ptr))) {
            bool initialized = false;
            for (auto p : *In->at(variableId(Ptr)).getAsPointer().value()) {
                if (!initialized && In->contains(p)) {
                    outMap->insert_or_assign(variableId(I), ReachingAnalysisValueType(In->at(p)));
                    initialized = true;
                } else if (In->contains(p)){
                    joinTheData(&outMap->at(variableId(I)), &In->at(p));
                }
            }
        }
    } else if (auto Cast = llvm::dyn_cast<llvm::CastInst>(I)) {
        if (Cast->getSrcTy()->isPointerTy() && Cast->getDestTy()->isPointerTy() && In->contains(variableId(Cast->getOperand(0)))) {
            outMap->insert_or_assign(variableId(I), ReachingAnalysisValueType(In->at(variableId(Cast->getOperand(0)))));
        }
    } else {
        // set current register definition as unique
        outMap->insert_or_assign(variableId(I), ReachingAnalysisValueType::Value(std::set<Value*>()));
    }
    return outMap;
}
