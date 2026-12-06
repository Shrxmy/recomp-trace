cmake_minimum_required(VERSION 3.16)
project(recomp_trace_runtime LANGUAGES C CXX)

add_library(recomp_trace_runtime INTERFACE)
target_include_directories(recomp_trace_runtime INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(recomp_trace_runtime INTERFACE cxx_std_17)
