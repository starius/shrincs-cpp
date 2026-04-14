cmake_minimum_required(VERSION 3.15)

project(mpc_libote_triple_worker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(libOTe REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)

set(SHRINCS_PARAMSET "L" CACHE STRING "SHRINCS parameter set (L or B)")
set_property(CACHE SHRINCS_PARAMSET PROPERTY STRINGS L B)
string(TOUPPER "${SHRINCS_PARAMSET}" SHRINCS_PARAMSET)
if(NOT SHRINCS_PARAMSET STREQUAL "L" AND NOT SHRINCS_PARAMSET STREQUAL "B")
  message(FATAL_ERROR "SHRINCS_PARAMSET must be L or B")
endif()

file(GLOB SHRINCS_SOURCES ../../src/*.cpp)
list(REMOVE_ITEM SHRINCS_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/../../src/main.cpp")

add_executable(
  mpc_libote_triple_worker
  main.cpp
  ${SHRINCS_SOURCES}
)

target_compile_definitions(
  mpc_libote_triple_worker
  PRIVATE
    "SHRINCS_${SHRINCS_PARAMSET}"
    MPC_ENABLE_LIBOTE_SECURE_KERNELS
)
target_compile_options(
  mpc_libote_triple_worker
  PRIVATE
    -Wno-deprecated-declarations
)
target_include_directories(
  mpc_libote_triple_worker
  PRIVATE
    ../../include
)
target_link_libraries(
  mpc_libote_triple_worker
  PRIVATE
    oc::libOTe
    OpenSSL::SSL
    OpenSSL::Crypto
)
