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
 *    Calls to functions defined in the module do not change the state,
 *    unless -ms-cautious is given (see below).
 * 3. After the fixpoint, replays each block once and checks every
 *    instruction against the state just before it.
 *
 * Reports are printed to stdout, one per line:
 *   BUG CWE-415 double-free file.c:34 fn=<function> conf=must|may
 *
 * Run with:
 *   opt -load-pass-plugin=build/MemSafetyPass.so \
 *       -passes='function(mem2reg),memsafety' -disable-output file.bc
 * Options: -ms-pta=fs|fi, -ms-report-may=0|1, -ms-cautious, -ms-debug.
 *
 * -ms-cautious trades precision for recall, for a later filter (such as an
 * LLM) to remove the false alarms. It adds two over-approximations:
 *  - After a call to a function defined in the module (directly or through a
 *    function pointer), every object the callee or its transitive callees may
 *    free is MaybeFreed (a weak free).
 *  - On entry to every function except main, every object that some free in
 *    the module may release is MaybeFreed: a caller may have freed it.
 * Both only add MaybeFreed, so the extra reports are conf=may.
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
  void transfer(const Instruction &I, HeapState &H, const MemoryModel &MM) const;

  /// For -ms-cautious: fills MayFree and FreedAnywhere.
  void summarize(Module &M, const MemoryModel &MM);

  /// Reports a bug at I if one of its accesses may reach freed memory in H.
  void check(const Instruction &I, const HeapState &H, const MemoryModel &MM);

  /// Computes Out[B] for every block of F, then runs check() on F.
  void analyze(Function &F, const MemoryModel &MM);

  /// Joins the Out states of B's predecessors.
  HeapState flowIn(const BasicBlock &B) const;

  using ObjSet = std::set<const MemObject *, ObjLess>;

  std::map<const BasicBlock *, HeapState> OutMap;
  /// State at the entry of the function being analysed (empty unless -ms-cautious).
  HeapState EntryState;
  /// -ms-cautious: objects each defined function may free, itself or in its callees.
  std::map<const Function *, ObjSet> MayFree;
  /// -ms-cautious: objects some free in the module may release.
  ObjSet FreedAnywhere;
};

}  // namespace dataflow

#endif  // MEM_SAFETY_ANALYSIS_H
