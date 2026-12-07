#ifndef MEMORY_MODEL_H
#define MEMORY_MODEL_H

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace llvm;

namespace dataflow {

//===----------------------------------------------------------------------===//
// Abstract objects and locations
//===----------------------------------------------------------------------===//

/// Offset meaning "somewhere in the object": the result of a variable or
/// out-of-bounds GEP. A store at kAnyOffset goes to the object's "any" cell,
/// which every load from the object also reads.
constexpr int64_t kAnyOffset = INT64_MIN;

/// Offsets further than this from the base of an object whose size is
/// unknown become kAnyOffset. This bounds the number of locations, so the
/// fixpoint terminates even with pointer arithmetic in loops.
constexpr int64_t kMaxOffset = 4096;

enum class ObjKind : uint8_t {
  Stack,     // alloca
  Heap,      // malloc / calloc / realloc / strdup / operator new
  Global,    // global variable
  Function,  // a function, as the target of a function pointer
  Unknown    // memory from outside the analysed code (args, external returns)
};

/// One abstract memory object per allocation site.
class MemObject {
 public:
  unsigned ID;
  ObjKind Kind;
  /// AllocaInst, CallBase (allocator call), GlobalVariable, Function or
  /// Argument; nullptr for the shared unknown object.
  const Value *Site;
  /// Size in bytes, when it is a compile-time constant.
  std::optional<uint64_t> Size;
  /// True if the object may stand for more than one concrete object at the
  /// same time (allocation inside a loop, the shared unknown object). Freeing
  /// a summary object can only be a weak update.
  bool Summary;
  /// Human-readable description for debug output.
  std::string Name;

  bool isHeap() const {
    return Kind == ObjKind::Heap;
  }
  bool canStrongUpdate() const {
    return !Summary;
  }
};

/// Orders objects by ID, so containers iterate deterministically.
struct ObjLess {
  bool operator()(const MemObject *A, const MemObject *B) const {
    return A->ID < B->ID;
  }
};

/// A pointer value: an object and a byte offset into it (or kAnyOffset).
struct AbsLoc {
  const MemObject *Obj;
  int64_t Off;

  bool operator<(const AbsLoc &O) const {
    if (Obj->ID != O.Obj->ID)
      return Obj->ID < O.Obj->ID;
    return Off < O.Off;
  }
  bool operator==(const AbsLoc &O) const {
    return Obj == O.Obj && Off == O.Off;
  }
  bool isAnyOffset() const {
    return Off == kAnyOffset;
  }
};

using LocSet = std::set<AbsLoc>;

raw_ostream &operator<<(raw_ostream &OS, const AbsLoc &L);
raw_ostream &operator<<(raw_ostream &OS, const LocSet &S);

//===----------------------------------------------------------------------===//
// Library calls the memory model and the checkers care about
//===----------------------------------------------------------------------===//

enum class MemCallKind {
  None,        // not a memory-relevant call
  Alloc,       // malloc, calloc, strdup, operator new, ...: returns a new heap object
  Realloc,     // realloc: new heap object, copies and frees argument 0
  Free,        // free, operator delete: frees argument 0
  Copy,        // memcpy / memmove (libc or intrinsic): copies arg 1 into arg 0
  ReturnsArg0  // strcpy, memset, ...: returns argument 0
};

/// The function a call statically targets, looking through pointer casts.
const Function *getCalledFunction(const CallBase &CB);

/// Classifies a call by the name of the function it calls.
MemCallKind classifyCall(const CallBase &CB);

//===----------------------------------------------------------------------===//
// MemoryModel: flow-insensitive, offset-sensitive Andersen analysis
//===----------------------------------------------------------------------===//

/**
 * @brief Whole-module, inclusion-based (Andersen) points-to analysis over
 * byte offsets.
 *
 * Top-level SSA pointers map to sets of (object, byte offset) locations.
 * Memory contents are cells keyed by an exact (object, byte offset): a load
 * at offset k only sees stores at offset k, or at kAnyOffset. Access sizes
 * and types are ignored.
 *
 * The analysis is flow- and context-insensitive. Calls to functions defined
 * in the module bind arguments to parameters and return values to the call,
 * including indirect calls through function pointers. Freed-ness depends on
 * program order, so it is not tracked here but in HeapState.
 */
class MemoryModel {
 public:
  /**
   * @param M The module to analyse.
   * @param FieldSensitive If false, every offset is treated as 0, which
   *        gives the classic field-insensitive analysis (one cell per object).
   */
  explicit MemoryModel(Module &M, bool FieldSensitive = true);

  /**
   * @brief The locations the pointer value V may hold.
   *
   * Works for instructions, arguments and constants (globals, functions,
   * constant GEPs and casts of them). An empty set means nothing is known
   * about V, for example a null pointer or a value the analysis never saw.
   */
  LocSet pointsTo(const Value *V) const;

  /// The abstract objects V may point into, regardless of offset.
  std::set<const MemObject *, ObjLess> objectsOf(const Value *V) const;

  /// True if A and B may point to the same byte offset of the same object.
  bool mayAlias(const Value *A, const Value *B) const;

  /// The object created by an allocation site (alloca, allocator call,
  /// global or function), or nullptr if Site is not one.
  const MemObject *objectFor(const Value *Site) const;

  /// What memory at L may contain, according to the analysis.
  LocSet contents(const AbsLoc &L) const;

  /// All objects, in creation order.
  const std::vector<std::unique_ptr<MemObject>> &objects() const {
    return Objects;
  }

  void print(raw_ostream &OS) const;

 private:
  Module &M;
  const DataLayout &DL;
  bool FieldSensitive;
  bool Changed = false;

  std::vector<std::unique_ptr<MemObject>> Objects;
  DenseMap<const Value *, MemObject *> SiteToObj;
  MemObject *UnknownObj = nullptr;

  /// Points-to sets of SSA values (instructions and arguments).
  DenseMap<const Value *, LocSet> VarPts;
  /// Contents of memory. (O, kAnyOffset) is the "any" cell of O.
  std::map<AbsLoc, LocSet> Cells;
  /// Points-to set of each function's return value.
  DenseMap<const Function *, LocSet> RetPts;
  /// Blocks that are part of a CFG cycle, per function.
  DenseMap<const Function *, std::set<const BasicBlock *>> CycleBlocks;

  // Objects.
  MemObject *createObject(ObjKind Kind,
      const Value *Site,
      std::optional<uint64_t> Size,
      bool Summary,
      std::string Name);
  MemObject *getOrCreateHeapObject(const CallBase &CB);
  MemObject *getOrCreateStackObject(const AllocaInst &AI);
  bool inCycle(const Instruction &I);
  std::string describeSite(const Value *Site) const;

  // Locations.
  AbsLoc shift(AbsLoc L, std::optional<int64_t> Delta) const;
  std::optional<int64_t> constantOffset(const GEPOperator &GEP) const;
  LocSet gepPts(const GEPOperator &GEP) const;

  // Constraints. Each one sets Changed when it adds a fact.
  void addAll(LocSet &Dst, const LocSet &Src);
  void add(LocSet &Dst, const AbsLoc &L);
  void store(const AbsLoc &Dst, const LocSet &Vals);
  LocSet load(const AbsLoc &Src) const;
  void copy(const AbsLoc &Dst, const AbsLoc &Src, std::optional<uint64_t> N);

  // Transfer functions.
  void initGlobals();
  void initGlobal(const MemObject *Obj, const Constant *C, int64_t Off);
  void initEntryArguments();
  void transfer(Instruction &I);
  void transferCall(CallBase &CB);
  void bindCall(CallBase &CB, const Function &Callee);
};

}  // namespace dataflow

#endif  // MEMORY_MODEL_H
