#include "HeapState.h"

namespace dataflow {

AllocState join(AllocState A, AllocState B) {
  if (A == B || B == AllocState::Bottom)
    return A;
  if (A == AllocState::Bottom)
    return B;
  // Two different non-bottom states: Live/Freed, or anything with MaybeFreed.
  return AllocState::MaybeFreed;
}

raw_ostream &operator<<(raw_ostream &OS, AllocState S) {
  switch (S) {
    case AllocState::Bottom:
      return OS << "Bottom";
    case AllocState::Live:
      return OS << "Live";
    case AllocState::Freed:
      return OS << "Freed";
    case AllocState::MaybeFreed:
      return OS << "MaybeFreed";
  }
  return OS;
}

void HeapState::set(const MemObject *O, AllocState V) {
  if (V == AllocState::Bottom)
    S.erase(O);
  else
    S[O] = V;
}

AllocState HeapState::get(const MemObject *O) const {
  auto It = S.find(O);
  return It == S.end() ? AllocState::Bottom : It->second;
}

bool HeapState::mayBeFreed(const MemObject *O) const {
  AllocState V = get(O);
  return V == AllocState::Freed || V == AllocState::MaybeFreed;
}

bool HeapState::mustBeFreed(const MemObject *O) const {
  return get(O) == AllocState::Freed;
}

void HeapState::onAlloc(const MemObject *O) {
  if (O)
    set(O, AllocState::Live);
}

std::set<const MemObject *, ObjLess> HeapState::freeCandidates(const LocSet &Targets) {
  std::set<const MemObject *, ObjLess> Result;
  for (auto &L : Targets) {
    bool Freeable = L.Obj->Kind == ObjKind::Heap || L.Obj->Kind == ObjKind::Unknown;
    if (Freeable && (L.Off == 0 || L.isAnyOffset()))
      Result.insert(L.Obj);
  }
  return Result;
}

void HeapState::onFree(const LocSet &Targets) {
  auto Candidates = freeCandidates(Targets);
  if (Candidates.empty())
    return;

  const MemObject *Only = Candidates.size() == 1 ? *Candidates.begin() : nullptr;
  bool Strong = Only && Only->canStrongUpdate() &&
                Targets.count(AbsLoc{Only, 0}) && !Targets.count(AbsLoc{Only, kAnyOffset});
  if (Strong) {
    set(Only, AllocState::Freed);
    return;
  }

  for (const MemObject *O : Candidates) {
    // An object we know nothing about is assumed live before a weak free:
    // the free may not apply to it, so it must not become definitely Freed.
    AllocState Old = get(O);
    if (Old == AllocState::Bottom)
      Old = AllocState::Live;
    set(O, dataflow::join(Old, AllocState::Freed));
  }
}

bool HeapState::joinWith(const HeapState &Other) {
  bool Changed = false;
  for (auto &[O, V] : Other.S) {
    AllocState Old = get(O);
    AllocState New = dataflow::join(Old, V);
    if (New != Old) {
      set(O, New);
      Changed = true;
    }
  }
  return Changed;
}

HeapState HeapState::join(const HeapState &A, const HeapState &B) {
  HeapState R = A;
  R.joinWith(B);
  return R;
}

void HeapState::print(raw_ostream &OS) const {
  OS << "{ ";
  for (auto &[O, V] : S)
    OS << O->Name << "=" << V << "; ";
  OS << "}";
}

}  // namespace dataflow
