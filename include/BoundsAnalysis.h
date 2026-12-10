#include "ReachingAnalysis.h"
#include <llvm-14/llvm/IR/PassManager.h>


struct BoundsAnalysis : public llvm::PassInfoMixin<BoundsAnalysis> {
    llvm::PreservedAnalyses run(llvm::Module &M, llvm::ModuleAnalysisManager &AM);
};
