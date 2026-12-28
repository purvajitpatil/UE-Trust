cmake_minimum_required(VERSION 3.22)
project(ue_exporter CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(prometheus-cpp CONFIG QUIET)
if(NOT prometheus-cpp_FOUND)
  include(FetchContent)
  set(ENABLE_PUSH OFF CACHE BOOL "" FORCE)
  set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
  set(ENABLE_COMPRESSION OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(prometheus-cpp
    GIT_REPOSITORY https://github.com/jupp0r/prometheus-cpp.git
    GIT_TAG v1.3.0
    GIT_SHALLOW ON)
  FetchContent_MakeAvailable(prometheus-cpp)
endif()

add_executable(ue_exporter main.cpp)
target_compile_options(ue_exporter PRIVATE -Wall -Wextra)
target_link_libraries(ue_exporter PRIVATE prometheus-cpp::pull)
