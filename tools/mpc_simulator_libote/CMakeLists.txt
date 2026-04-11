cmake_minimum_required(VERSION 3.15)

project(mpc_simulator_libote LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(libOTe REQUIRED)
find_package(OpenSSL REQUIRED)

file(GLOB SHRINCS_SOURCES ../../src/*.cpp)
list(REMOVE_ITEM SHRINCS_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/../../src/main.cpp")

add_executable(
  mpc_simulator_libote
  main.cpp
  ${SHRINCS_SOURCES}
)

target_compile_definitions(mpc_simulator_libote PRIVATE SHRINCS_L MPC_ENABLE_LIBOTE_SECURE_KERNELS)
target_compile_options(mpc_simulator_libote PRIVATE -Wno-deprecated-declarations)
target_include_directories(
  mpc_simulator_libote
  PRIVATE
    ../../include
)
target_link_libraries(mpc_simulator_libote PRIVATE oc::libOTe OpenSSL::Crypto)
