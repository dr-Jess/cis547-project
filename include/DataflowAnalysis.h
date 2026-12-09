#pragma once

#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/Pass.h"
#include "llvm/IR/Instruction.h"
#include <map>

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Value.h"
#include "llvm/IR/CFG.h"
#include <llvm/Support/raw_ostream.h>
#include "llvm/IR/PassManager.h"
#include <llvm-14/llvm/Passes/PassBuilder.h>
#include <llvm-14/llvm/Passes/PassPlugin.h>


using Instruction = llvm::Instruction;
using Function = llvm::Function;
using Value = llvm::Value;


template<typename D>
using InOutMap = std::map<Instruction*, D*>;

std::string variableId(const Value *Val);

std::string addressId(const Value *Val);

template<class L>
std::string llvm_type_to_str(L& llvm_class) {
  std::string str = std::string();
  llvm::raw_string_ostream stream(str);
  stream << llvm_class;
  return str;
}

// D is a type that represents the type of the data for In, Out, and Kill
template<typename D>
class FunctionAnalysis {
public:
  /// initial setup (ex: create a pointerset or something)
  virtual void setup(Function* F) = 0;

  // create new malloc'ed empty data
  virtual D* emptyData() = 0;

  // make a copy of data
  virtual D* copyData(D* data) = 0;

  virtual bool dataEquals(D* data1, D* data2) = 0;

  // join `toJoin` into `joiner` IN PLACE
  virtual void join(D* joiner, D* toJoin) = 0;

  // output representation of data to a string
  virtual std::string dataToStr(D* data) = 0;

  // transfer function for a specific instruction
  virtual D* transfer(Instruction* instruction, D* In) = 0;

  virtual ~FunctionAnalysis() = default;
};

/**
 * @brief Get the Predecessors of a given instruction in the control-flow graph.
 *
 * @param Inst The instruction to get the predecessors of.
 * @return Vector of all predecessors of Inst.
 */
std::vector<Instruction *> getPredecessors(Instruction *Inst);

/**
 * @brief Get the successors of a given instruction in the control-flow graph.
 *
 * @param Inst The instruction to get the successors of.
 * @return Vector of all successors of Inst.
 */
std::vector<Instruction *> getSuccessors(Instruction *Inst);

template<typename D>
class FunctionDataflowAnalysis {
public:
  InOutMap<D> InMap = InOutMap<D>();
  InOutMap<D> OutMap = InOutMap<D>();
  Function* function;
  FunctionAnalysis<D>* analysis;

  FunctionDataflowAnalysis(Function* F, FunctionAnalysis<D>* analysis) {
    function = F;
    this->analysis = analysis;

    llvm::SetVector<Instruction *> WorkSet;

    /**
     * First, find the arguments of function call and instantiate abstract domain values
     * for each argument.
     * Initialize the WorkSet and PointerSet with all the instructions in the function.
     *
     * While the WorkSet is not empty:
     * - Pop an instruction from the WorkSet.
     * - Construct it's Incoming Memory using flowIn.
     * - Evaluate the instruction using transfer and create the OutMemory.
     * - Use flowOut along with the previous Out memory and the current Out
     *   memory, to check if there is a difference between the two to update the
     *   OutMap and add all successors to WorkSet.
     */
    if (F->empty())
      return;

    // setup analysis
    analysis->setup(F);

    // setup worklist
    for (llvm::inst_iterator Iter = inst_begin(F), End = inst_end(F); Iter != End; ++Iter) {
      WorkSet.insert(&(*Iter));
      InMap[&*Iter] = analysis->emptyData();
      OutMap[&*Iter] = analysis->emptyData();
    }

    while (!WorkSet.empty()) {
      Instruction *Inst = WorkSet.back();
      WorkSet.pop_back();

      // Flow in: join the Out memories of all predecessors into In.
      D* InData = InMap[Inst];

      for (Instruction *Pred : getPredecessors(Inst)) {
        analysis->join(InData, OutMap[Pred]);
      }

      // run transfer
      D* NOut = analysis->transfer(Inst, InData);

      // Flow out: compare with the previous Out memory, update OutMap and
      // enqueue successors on change.
      if (!analysis->dataEquals(OutMap[Inst], NOut)) {
        auto old = OutMap[Inst];
        OutMap[Inst] = NOut;
        for (Instruction *Succ : getSuccessors(Inst)) {
          WorkSet.insert(Succ);
        }
        delete old;
      } else {
        delete NOut;
      }
    }
  }

  std::string AnalysisResultsStr() {
    std::string outStr = "Dataflow Analysis Results:\n";
    for (llvm::inst_iterator Iter = inst_begin(function), E = inst_end(function); Iter != E; ++Iter) {
      auto Inst = &(*Iter);
      outStr.append("Instruction: ");
      outStr.append(llvm_type_to_str(*Inst));
      outStr.push_back('\n');
      outStr.append("In set: \n");
      D* InMem = InMap[Inst];
      outStr.append(analysis->dataToStr(InMem));
      outStr.append("\nOut set: \n");
      D* OutMem = OutMap[Inst];
      outStr.append(analysis->dataToStr(OutMem));
      outStr.push_back('\n');
    }
    return outStr;
  }
};


#define PASS_TYPE(pass_name) DataFlowLLVMPass_##pass_name

#define CREATE_LLVM_DATAFLOW_PASS(pass_name, analysis_class, data_class) \
struct PASS_TYPE(pass_name) : public llvm::PassInfoMixin<PASS_TYPE(pass_name)> { \
  llvm::PreservedAnalyses run(llvm::Module &M, llvm::ModuleAnalysisManager &AM) { \
    for (Function &F : M) { \
      if (!F.isDeclaration()) { \
        auto analysis = analysis_class(); \
        FunctionDataflowAnalysis<data_class> funcAnalysis = FunctionDataflowAnalysis<data_class>(&F, (FunctionAnalysis<data_class>*) &analysis); \
        llvm::errs() << funcAnalysis.AnalysisResultsStr() << '\n'; \
      } \
    } \
    return llvm::PreservedAnalyses::all(); \
  }; \
}; \
extern "C" LLVM_ATTRIBUTE_WEAK llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() { \
  return {LLVM_PLUGIN_API_VERSION, #pass_name, "1.0.0", [](llvm::PassBuilder &PB) { \
    PB.registerPipelineParsingCallback( \
      [](llvm::StringRef Name, llvm::ModulePassManager &MPM, \
         llvm::ArrayRef<llvm::PassBuilder::PipelineElement>) { \
        if (Name == #pass_name) { \
          MPM.addPass(PASS_TYPE(pass_name)()); \
          return true; \
        } \
        return false; \
      }); \
  }}; \
}
