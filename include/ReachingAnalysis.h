#pragma once

#include "DataflowAnalysis.h"
#include "rich_enum.h"

class ReachingAnalysisValueType {
 private:
  ReachingAnalysisValueType() = default;
  std::variant<std::set<std::string>, std::set<llvm::Value*>, std::monostate> data =
      std::monostate();

 public:
  auto operator<=>(const ReachingAnalysisValueType&) const = default;
  // ReachingAnalysisValueType(const ReachingAnalysisValueType& res) = default;
  static ReachingAnalysisValueType Pointer(auto val) {
    auto out = ReachingAnalysisValueType();
    out.data.template emplace<0>(std::move(val));
    return out;
  }
  auto getAsPointer() {
    return isPointer() ? std::optional(&std::get<0>(data)) : std::nullopt;
  }
  bool isPointer() {
    return 0 == data.index();
  }
  static ReachingAnalysisValueType Value(std::set<llvm::Value*> val) {
    auto out = ReachingAnalysisValueType();
    out.data.emplace<1>(std::move(val));
    return out;
  }
  auto getAsValue() {
    return isValue() ? std::optional(&std::get<1>(data)) : std::nullopt;
  }
  bool isValue() {
    return 0 + 1 == data.index();
  }
};

// reaching definition for POINTERS
using ReachingMap = std::map<std::string, ReachingAnalysisValueType>;

class PointerReachingAnalysis : FunctionAnalysis<ReachingMap> {
public:
    std::map<std::string, uint64_t> ptr_bound = std::map<std::string, uint64_t>();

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

// CREATE_LLVM_DATAFLOW_PASS(reaching, PointerReachingAnalysis, ReachingMap);
