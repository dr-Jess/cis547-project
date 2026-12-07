cmake_minimum_required(VERSION 3.10)
project(cis547-project)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(LLVM 14 REQUIRED CONFIG)
list(APPEND CMAKE_MODULE_PATH "${LLVM_CMAKE_DIR}")
include(HandleLLVMOptions)
include(AddLLVM)

message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION}")

add_definitions(${LLVM_DEFINITIONS})
include_directories(${LLVM_INCLUDE_DIRS} include)
link_directories(${LLVM_LIBRARY_DIRS} ${CMAKE_CURRENT_BINARY_DIR})

# LLVM pass plugin (based on lab 7: dataflow + pointer analysis), run with:
#   opt -load-pass-plugin=build/DivZeroPass.so -passes=DivZero ...
add_llvm_library(DivZeroPass MODULE
  src/PointerAnalysis.cpp
  src/DivZeroAnalysis.cpp
  src/Transfer.cpp
  src/ChaoticIteration.cpp
  src/Domain.cpp
  src/Utils.cpp
  )

# Double-free / use-after-free checker, run with:
#   opt -load-pass-plugin=build/MemSafetyPass.so -passes='function(mem2reg),memsafety' ...
add_llvm_library(MemSafetyPass MODULE
  src/MemoryModel.cpp
  src/HeapState.cpp
  src/MemSafetyAnalysis.cpp
  )

# Patterns from the labs, uncomment as needed:
#
# Runtime library linked into instrumented programs (lab2/lab3/lab5):
# add_library(runtime MODULE
#   lib/runtime.c
#   )
#
# Standalone tool that reads a .ll file (lab8):
# add_executable(tool
#   src/Tool.cpp
#   )
# llvm_map_components_to_libnames(llvm_libs support core irreader)
# target_link_libraries(tool ${llvm_libs})
#
# z3 (lab9): the image ships libz3-dev
# target_link_libraries(tool ${llvm_libs} z3)
