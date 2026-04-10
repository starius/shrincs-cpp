cmake_minimum_required(VERSION 3.15)

project(mpc_ot_smoke LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(libOTe REQUIRED)

add_executable(mpc_ot_smoke main.cpp)
target_link_libraries(mpc_ot_smoke PRIVATE oc::libOTe)
