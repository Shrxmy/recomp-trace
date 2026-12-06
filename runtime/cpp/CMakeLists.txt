cmake_minimum_required(VERSION 3.16)
project(recomp_trace_runtime LANGUAGES C CXX)

add_library(recomp_trace_runtime INTERFACE)
target_include_directories(recomp_trace_runtime INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(recomp_trace_runtime INTERFACE cxx_std_17)

option(RECOMP_TRACE_BUILD_TESTS "Build C++17 <-> Rust FFI interop tests" OFF)
set(RECOMP_TRACE_FFI_LIB "" CACHE FILEPATH "Path to compiled recomp_trace_ffi import/static library")

if(RECOMP_TRACE_BUILD_TESTS)
    if(NOT RECOMP_TRACE_FFI_LIB)
        message(FATAL_ERROR "Set -DRECOMP_TRACE_FFI_LIB=/path/to/recomp_trace_ffi.dll.lib (or librecomp_trace_ffi.a)")
    endif()
    add_executable(recomp_trace_interop_test tests/test_interop.cpp)
    target_link_libraries(recomp_trace_interop_test PRIVATE recomp_trace_runtime "${RECOMP_TRACE_FFI_LIB}")
    if(MSVC)
        target_compile_definitions(recomp_trace_interop_test PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(recomp_trace_interop_test PRIVATE /W4 /WX)
    else()
        target_compile_options(recomp_trace_interop_test PRIVATE -Wall -Wextra -Werror)
    endif()
endif()
