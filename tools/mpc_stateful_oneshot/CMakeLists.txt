cmake_minimum_required(VERSION 3.15)

project(mpc_stateful_oneshot LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(libOTe REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
find_package(emp-ag2pc QUIET)

set(SHRINCS_PARAMSET "L" CACHE STRING "SHRINCS parameter set (L or B)")
set_property(CACHE SHRINCS_PARAMSET PROPERTY STRINGS L B)
string(TOUPPER "${SHRINCS_PARAMSET}" SHRINCS_PARAMSET)
if(NOT SHRINCS_PARAMSET STREQUAL "L" AND NOT SHRINCS_PARAMSET STREQUAL "B")
  message(FATAL_ERROR "SHRINCS_PARAMSET must be L or B")
endif()

file(GLOB SHRINCS_SOURCES ../../src/*.cpp)
list(REMOVE_ITEM SHRINCS_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/../../src/main.cpp")

add_executable(
  mpc_stateful_oneshot
  main.cpp
  ${SHRINCS_SOURCES}
  ../../.sources/libOTe/cryptoTools/cryptoTools/Circuit/BetaCircuit.cpp
  ../../.sources/libOTe/cryptoTools/cryptoTools/Circuit/BetaLibrary.cpp
)

target_compile_definitions(
  mpc_stateful_oneshot
  PRIVATE
    "SHRINCS_${SHRINCS_PARAMSET}"
    MPC_ENABLE_LIBOTE_SECURE_KERNELS
    ENABLE_CIRCUITS
)
if(emp-ag2pc_FOUND)
  target_compile_definitions(
    mpc_stateful_oneshot
    PRIVATE
      SHRINCS_HAVE_EMP_AG2PC
  )
endif()
target_compile_options(
  mpc_stateful_oneshot
  PRIVATE
    -O1
    -Wno-deprecated-declarations
)
if(emp-ag2pc_FOUND AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
  target_compile_options(
    mpc_stateful_oneshot
    PRIVATE
      -mssse3
      -msse4.1
      -maes
      -mpclmul
  )
endif()
target_include_directories(
  mpc_stateful_oneshot
  PRIVATE
    ../../include
    ../../.sources/libOTe/cryptoTools
)
if(emp-ag2pc_FOUND)
  target_include_directories(
    mpc_stateful_oneshot
    PRIVATE
      ${EMP-AG2PC_INCLUDE_DIRS}
  )
endif()
target_link_libraries(
  mpc_stateful_oneshot
  PRIVATE
    oc::libOTe
    OpenSSL::SSL
    OpenSSL::Crypto
)
if(emp-ag2pc_FOUND)
  target_link_libraries(
    mpc_stateful_oneshot
    PRIVATE
      ${EMP-AG2PC_LIBRARIES}
  )
endif()
