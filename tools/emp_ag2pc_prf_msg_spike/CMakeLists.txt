cmake_minimum_required(VERSION 3.15)

project(emp_ag2pc_prf_msg_spike LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(emp-ag2pc REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_executable(emp_ag2pc_prf_msg_spike main.cpp)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
  target_compile_options(
    emp_ag2pc_prf_msg_spike
    PRIVATE
      -mssse3
      -msse4.1
      -maes
      -mpclmul
  )
endif()

target_include_directories(
  emp_ag2pc_prf_msg_spike
  PRIVATE
    ${EMP-AG2PC_INCLUDE_DIRS}
)

target_link_libraries(
  emp_ag2pc_prf_msg_spike
  PRIVATE
    ${EMP-AG2PC_LIBRARIES}
    OpenSSL::Crypto
)
