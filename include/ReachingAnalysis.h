#pragma once

#include "DataflowAnalysis.h"

// reaching definition for POINTERS
using ReachingMap = std::map<std::string, std::set<std::pair<std::string, Instruction*>>>;

class PointerReachingAnalysis : FunctionAnalysis<ReachingMap> {
public:
    void setup(Function* F) override;

    // create new malloc'ed empty data
    ReachingMap* emptyData() override;

    // make a copy of data
    ReachingMap* copyData(ReachingMap* data) override;

    bool dataEquals(ReachingMap* data1, ReachingMap* data2) override;

    // join `toJoin` into `joiner` IN PLACE
    void join(ReachingMap* joiner, ReachingMap* toJoin) override;

    // output representation of data to a string
    std::string dataToStr(ReachingMap* data) override;

    // transfer function for a specific instruction
    ReachingMap* transfer(Instruction* instruction, ReachingMap* In) override;
};

CREATE_LLVM_DATAFLOW_PASS(reaching, PointerReachingAnalysis, ReachingMap);
