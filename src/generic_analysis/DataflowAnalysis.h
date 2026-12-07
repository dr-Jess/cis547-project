#pragma once

#include "llvm/IR/Function.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/Pass.h"
#include "llvm/IR/Instruction.h"
#include <map>

#include "llvm/ADT/iterator.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Value.h"
#include "llvm/IR/CFG.h"


using Instruction = llvm::Instruction;
using Function = llvm::Function;


template<typename D>
using InOutMap = std::map<Instruction*, D>;

// D is a type that represents the type of the data for In, Out, and Kill
template<typename D>
class FunctionAnalysis {
public:
  /// initial setup (ex: create a pointerset or something)
  void setup(Function& F) = 0;

  // create new malloc'ed empty data
  D* emptyData() = 0;

  // make a copy of data
  D* copyData(D* data) = 0;

  bool dataEquals(D* data1, D* data2) = 0;

  // join `toJoin` into `joiner` IN PLACE
  void join(D* joiner, D* toJoin) = 0;

  // transfer function for a specific instruction
  D* transfer(Instruction* instruction, D* In) = 0;
};

/**
 * @brief Get the Predecessors of a given instruction in the control-flow graph.
 *
 * @param Inst The instruction to get the predecessors of.
 * @return Vector of all predecessors of Inst.
 */
std::vector<Instruction *> getPredecessors(Instruction *Inst) {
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

/**
 * @brief Get the successors of a given instruction in the control-flow graph.
 *
 * @param Inst The instruction to get the successors of.
 * @return Vector of all successors of Inst.
 */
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

template<typename D>
class DataflowAnalysis {
public:
  std::map<Instruction*, D*> InMap;
  std::map<Instruction*, D*> OutMap;

  DataflowAnalysis(Function &F, FunctionAnalysis<D>& analysis) {
    SetVector<Instruction *> WorkSet;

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
    if (F.empty())
      return;

    // setup analysis
    analysis.setup(F);

    // setup worklist
    for (llvm::inst_iterator Iter = inst_begin(F), End = inst_end(F); Iter != End; ++Iter) {
      WorkSet.insert(&(*Iter));
    }

    while (!WorkSet.empty()) {
      Instruction *Inst = WorkSet.back();
      WorkSet.pop_back();

      // Flow in: join the Out memories of all predecessors into In.
      D* InData = analysis.copyData(InMap[Inst]);

      for (Instruction *Pred : getPredecessors(Inst)) {
        analysis.join(InData, OutMap[Pred]);
      }

      // run transfer
      D* NOut = transfer(Inst, InData);

      // Flow out: compare with the previous Out memory, update OutMap and
      // enqueue successors on change.
      if (!analysis.dataEquals(OutMap[Inst], NOut)) {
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
};
