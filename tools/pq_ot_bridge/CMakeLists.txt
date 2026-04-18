cmake_minimum_required(VERSION 3.15)

project(pq_ot_bridge LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(libOTe REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)

add_executable(pq_ot_bridge main.cpp)
target_compile_options(
  pq_ot_bridge
  PRIVATE
    -Wno-deprecated-declarations
)
target_link_libraries(
  pq_ot_bridge
  PRIVATE
    oc::libOTe
    OpenSSL::SSL
    OpenSSL::Crypto
)
