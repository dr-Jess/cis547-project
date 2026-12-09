#ifndef UTILS_H
#define UTILS_H

#include "DivZeroAnalysis.h"

#include <map>

extern const char *WHITESPACES;

/**
 * @brief Get a human-readable string name for an llvm Value
 *
 * @param Val The llvm Value to get the string representation of
 * @return std::string The string representation of Val.
 */
std::string variableId(const Value *Val);

/**
 * @brief Encode the memory address of an llvm Value
 *
 * @param Val The llvm Value to get the encoding of
 * @return std::string The encoded memory address of Val
 */
std::string addressId(const Value *Val);

#endif  // UTILS_H
