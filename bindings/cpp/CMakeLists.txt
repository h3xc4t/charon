# The C++ interface as the target charon::charon. Set CHARON_LIBRARY to the C library that
# `cargo build --release` makes in ../c, or that of a release in ../lib, on Windows to its import library.
cmake_minimum_required(VERSION 3.25)
project(charon-cpp VERSION 0.1.2 LANGUAGES CXX)

find_library(CHARON_LIBRARY NAMES charon_c charon_c.dll
    PATHS "${CMAKE_CURRENT_SOURCE_DIR}/../lib" "${CMAKE_CURRENT_SOURCE_DIR}/../c/target/release" NO_DEFAULT_PATH REQUIRED)

add_library(charon INTERFACE)
add_library(charon::charon ALIAS charon)
target_compile_features(charon INTERFACE cxx_std_23)
target_include_directories(charon INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/../c/include")
target_link_libraries(charon INTERFACE "${CHARON_LIBRARY}")

if(PROJECT_IS_TOP_LEVEL)
    enable_testing()
    add_executable(client tests/client.cpp)
    target_link_libraries(client PRIVATE charon::charon)
    add_test(NAME client COMMAND client "${CMAKE_CURRENT_BINARY_DIR}/client-file")
endif()
