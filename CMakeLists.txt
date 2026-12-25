cmake_minimum_required(VERSION 3.30)
project(benchmark-aes VERSION 1.0.0 LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_PERF OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(submodules/isa-l_crypto)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_LIBSSL OFF CACHE BOOL "" FORCE)
set(BUILD_TOOL OFF CACHE BOOL "" FORCE)
set(DISABLE_GO ON CACHE BOOL "" FORCE)
set(ENABLE_SOURCE_MODIFICATION OFF CACHE BOOL "" FORCE)
add_subdirectory(submodules/aws-lc EXCLUDE_FROM_ALL)

# Isolate AWS-LC in a shared wrapper library with hidden libcrypto symbols so it
# does not collide with system OpenSSL::Crypto at link time or runtime.
add_library(awslc_wrapper SHARED src/aws_lc_test.cpp)
target_include_directories(awslc_wrapper PUBLIC include)
target_link_libraries(awslc_wrapper PRIVATE crypto)
target_link_options(awslc_wrapper PRIVATE
    "-Wl,--exclude-libs,ALL"
    "-Wl,-Bsymbolic"
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/awslc_wrapper.map")
set_property(TARGET awslc_wrapper APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/awslc_wrapper.map")

add_executable(${PROJECT_NAME} src/main.cpp)

target_include_directories(${PROJECT_NAME} PUBLIC include)

find_package(OpenSSL REQUIRED)
target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::Crypto isal_crypto awslc_wrapper)