#ifndef MEM_SAFETY_ANALYSIS_H
#define MEM_SAFETY_ANALYSIS_H

#include "HeapState.h"
#include "MemoryModel.h"
#include "llvm/IR/PassManager.h"

#include <map>
#include <vector>

namespace dataflow {

/**
 * @brief Double-free (CWE-415) and use-after-free (CWE-416) checker.
 *
 * 1. Builds a MemoryModel for the module (flow-insensitive Andersen).
 * 2. For each function, runs an intraprocedural chaotic iteration over
 *    basic blocks with a HeapState as the dataflow fact:
 *      In[B]  = join of Out[P] over all predecessors P of B
 *      Out[B] = transfer of every instruction of B, in order, applied to In[B]
 *    Calls to functions defined in the module do not change the state.
 * 3. After the fixpoint, replays each block once and checks every
 *    instruction against the state just before it.
 *
 * Reports are printed to stdout, one per line:
 *   BUG CWE-415 double-free file.c:34 fn=<function> conf=must|may
 *
 * Run with:
 *   opt -load-pass-plugin=build/MemSafetyPass.so \
 *       -passes='function(mem2reg),memsafety' -disable-output file.bc
 * Options: -ms-pta=fs|fi, -ms-report-may=0|1, -ms-debug.
 */
struct MemSafetyAnalysis : public PassInfoMixin<MemSafetyAnalysis> {
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &AM);

 private:
  /// A pointer an instruction dereferences or frees, and the bug it would be.
  struct Access {
    const Value *Ptr;
    bool IsFree;  // CWE-415 if true, CWE-416 otherwise
  };

  /// The pointers instruction I frees or dereferences.
  static std::vector<Access> accesses(const Instruction &I);

  /// Applies the effect of I on the allocation state H.
  static void transfer(const Instruction &I, HeapState &H, const MemoryModel &MM);

  /// Reports a bug at I if one of its accesses may reach freed memory in H.
  void check(const Instruction &I, const HeapState &H, const MemoryModel &MM);

  /// Computes Out[B] for every block of F, then runs check() on F.
  void analyze(Function &F, const MemoryModel &MM);

  /// Joins the Out states of B's predecessors.
  HeapState flowIn(const BasicBlock &B) const;

  std::map<const BasicBlock *, HeapState> OutMap;
};

}  // namespace dataflow

#endif  // MEM_SAFETY_ANALYSIS_H
