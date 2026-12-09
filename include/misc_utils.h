#pragma once

/// sets the sigint handler for this process
#include <functional>
#include <optional>
#include <sys/time.h>

/// hash for pair, not a great hash but whatever...
template<typename T1, typename T2>
struct std::hash<std::pair<T1, T2>> {
    size_t operator()(const std::pair<T1, T2>& p) const noexcept {
        return std::hash<T1>{}(p.first) ^ std::hash<T2>{}(p.second);
    }
};

template<typename M>
bool mapContains(const M& map, const typename M::key_type& key) {
    if (map.find(key) == map.end()) {
        return false;
    }
    return true;
}

template<typename M>
std::optional<typename M::mapped_type*> mapGet(M& map, const typename M::key_type& key) {
    auto result = map.find(key);
    if (result == map.end()) {
        return std::nullopt;
    }
    return std::optional(&(result->second));
}
