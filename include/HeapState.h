#ifndef HEAP_STATE_H
#define HEAP_STATE_H

#include "MemoryModel.h"

#include <map>

namespace dataflow {

//===----------------------------------------------------------------------===//
// Flow-sensitive allocation state of abstract objects
//===----------------------------------------------------------------------===//

/**
 * @brief Allocation state of one abstract object at one program point.
 *
 *            MaybeFreed
 *            /        \
 *         Live       Freed
 *            \        /
 *             Bottom
 *
 * Bottom: nothing known yet (no allocation or free seen on any path).
 */
enum class AllocState : uint8_t { Bottom, Live, Freed, MaybeFreed };

AllocState join(AllocState A, AllocState B);
raw_ostream &operator<<(raw_ostream &OS, AllocState S);

/**
 * @brief Maps each abstract object to its AllocState at one program point.
 *
 * This is the dataflow fact the chaotic iteration carries per instruction.
 * The MemoryModel says which objects a pointer may refer to; HeapState says
 * whether those objects are still alive at this point.
 *
 * Objects that are absent from the map are Bottom.
 */
class HeapState {
 public:
  /// An allocation site executed: its object is Live (a strong update, also
  /// for summary objects: a fresh allocation in a loop is assumed live).
  void onAlloc(const MemObject *O);

  /**
   * @brief free(p) / delete p, where Targets = MM.pointsTo(p).
   *
   * Only locations at offset 0 or kAnyOffset of heap or unknown objects
   * count: freeing at another offset, or freeing stack or global memory,
   * is a different bug and leaves the state unchanged.
   *
   * If exactly one object qualifies, at offset 0, and it is not a summary,
   * it becomes Freed (strong update). Otherwise every candidate is joined
   * with Freed (weak update): a Live object becomes MaybeFreed.
   */
  void onFree(const LocSet &Targets);

  AllocState get(const MemObject *O) const;

  /// Freed or MaybeFreed.
  bool mayBeFreed(const MemObject *O) const;
  /// Freed.
  bool mustBeFreed(const MemObject *O) const;

  /// Join Other into this state. Returns true if this state changed.
  bool joinWith(const HeapState &Other);
  static HeapState join(const HeapState &A, const HeapState &B);

  bool operator==(const HeapState &Other) const {
    return S == Other.S;
  }
  bool operator!=(const HeapState &Other) const {
    return !(*this == Other);
  }

  void print(raw_ostream &OS) const;

  /// The objects free(p) could release, given Targets = MM.pointsTo(p).
  static std::set<const MemObject *, ObjLess> freeCandidates(const LocSet &Targets);

 private:
  void set(const MemObject *O, AllocState V);

  std::map<const MemObject *, AllocState, ObjLess> S;
};

}  // namespace dataflow

#endif  // HEAP_STATE_H
