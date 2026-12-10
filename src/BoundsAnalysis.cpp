#include "BoundsAnalysis.h"
#include "DataflowAnalysis.h"


void BoundsChecks(llvm::Function* F) {
    auto x = PointerReachingAnalysis();
    FunctionDataflowAnalysis<ReachingMap> funcAnalysis = FunctionDataflowAnalysis<ReachingMap>(F, (FunctionAnalysis<ReachingMap>*) &x);

    for (llvm::inst_iterator Iter = inst_begin(F), End = inst_end(F); Iter != End; ++Iter) {
        auto inst = &*Iter;
        if (auto Gep = llvm::dyn_cast<llvm::GetElementPtrInst>(inst)) {
            auto Ptr = Gep->getPointerOperand();
            llvm::APInt res = llvm::APInt(64, 0, false);
            Gep->accumulateConstantOffset(F->getParent()->getDataLayout(), res);
            uint64_t offset = res.getZExtValue();
            uint64_t max_mem_offset = offset + F->getParent()->getDataLayout().getTypeAllocSize(Gep->getResultElementType());
            auto InMapData = funcAnalysis.InMap[inst];
            if (InMapData->contains(variableId(Ptr))) {
                auto ptr_val = InMapData->at(variableId(Ptr));
                if (ptr_val.isPointer()) {
                    auto val = ptr_val.getAsPointer().value();
                    for (auto t : *val) {
                        if (x.ptr_bound.contains(t)) {
                            if (x.ptr_bound[t] <= max_mem_offset) {
                                std::string Loc = "?:0";
                                if (const llvm::DebugLoc &DL = inst->getDebugLoc()) {
                                    Loc = DL->getFilename().str() + ":" + std::to_string(DL.getLine());\
                                }
                                llvm::outs() << "BUG " << ("CWE-125 Out-of-bounds Read ") << Loc << " fn=" << inst->getFunction()->getName() << " conf=" << "may" << "\n";
                            }
                        }
                    }
                }
            }
        }
    }
}

llvm::PreservedAnalyses BoundsAnalysis::run(llvm::Module &M, llvm::ModuleAnalysisManager &AM) {
    for (Function &F : M) {
        if (!F.isDeclaration()) {
            // auto analysis = PointerReachingAnalysis();
            // FunctionDataflowAnalysis<ReachingMap> funcAnalysis = FunctionDataflowAnalysis<ReachingMap>(&F, (FunctionAnalysis<ReachingMap>*) &analysis);
            // llvm::errs() << funcAnalysis.AnalysisResultsStr() << '\n';
            BoundsChecks(&F);
        }
    }
    return llvm::PreservedAnalyses::all();
};

extern "C" LLVM_ATTRIBUTE_WEAK llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {LLVM_PLUGIN_API_VERSION, "bounds", "1.0.0", [](llvm::PassBuilder &PB) {
        PB.registerPipelineParsingCallback(
            [](llvm::StringRef Name, llvm::ModulePassManager &MPM,
               llvm::ArrayRef<llvm::PassBuilder::PipelineElement>) {
                if (Name == "bounds") {
                    MPM.addPass(BoundsAnalysis());
                    return true;
                }
                return false;
               });
    }};
}
