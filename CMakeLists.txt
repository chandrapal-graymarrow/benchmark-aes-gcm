cmake_minimum_required(VERSION 3.30)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
endif()

project(benchmark-aes VERSION 1.0.0 LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_FLAGS_RELEASE "-O3 -march=native -mtune=native -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -march=native -mtune=native -DNDEBUG" CACHE STRING "" FORCE)

set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_PERF OFF CACHE BOOL "" FORCE)
set(SAFE_PARAM OFF CACHE BOOL "" FORCE)
set(SAFE_DATA OFF CACHE BOOL "" FORCE)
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

include(ExternalProject)
find_package(Threads REQUIRED)

# Build BoringSSL out-of-tree via ExternalProject so its `crypto` target does
# not collide with AWS-LC's `crypto` target in the same CMake project.
set(BORINGSSL_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/boringssl-build")
set(BORINGSSL_CRYPTO_LIB "${BORINGSSL_BUILD_DIR}/libcrypto.a")
ExternalProject_Add(boringssl_ext
    SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/submodules/boringssl"
    BINARY_DIR "${BORINGSSL_BUILD_DIR}"
    CMAKE_ARGS
        -DBUILD_SHARED_LIBS=OFF
        -DBUILD_TESTING=OFF
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
        -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}
        "-DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}"
        "-DCMAKE_C_FLAGS_RELEASE=${CMAKE_C_FLAGS_RELEASE}"
        "-DCMAKE_CXX_FLAGS_RELEASE=${CMAKE_CXX_FLAGS_RELEASE}"
    BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target crypto --parallel
    INSTALL_COMMAND ""
    BUILD_BYPRODUCTS "${BORINGSSL_CRYPTO_LIB}"
)

add_library(boringssl_crypto STATIC IMPORTED)
set_target_properties(boringssl_crypto PROPERTIES
    IMPORTED_LOCATION "${BORINGSSL_CRYPTO_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/submodules/boringssl/include"
)
add_dependencies(boringssl_crypto boringssl_ext)

# Isolate BoringSSL in a shared wrapper library with hidden libcrypto symbols so
# it does not collide with system OpenSSL::Crypto or AWS-LC at link/runtime.
add_library(boringssl_wrapper SHARED src/boringssl_test.cpp)
add_dependencies(boringssl_wrapper boringssl_ext)
target_include_directories(boringssl_wrapper PUBLIC include)
target_link_libraries(boringssl_wrapper PRIVATE boringssl_crypto Threads::Threads)
target_link_options(boringssl_wrapper PRIVATE
    "-Wl,--exclude-libs,ALL"
    "-Wl,-Bsymbolic"
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/boringssl_wrapper.map")
set_property(TARGET boringssl_wrapper APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/boringssl_wrapper.map")

include(ProcessorCount)
ProcessorCount(OPENSSL_BUILD_JOBS)
if(OPENSSL_BUILD_JOBS EQUAL 0)
    set(OPENSSL_BUILD_JOBS 4)
endif()

# Build OpenSSL from submodule instead of using the OS-supplied libcrypto.so.
set(OPENSSL_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/openssl-build")
set(OPENSSL_INSTALL_DIR "${CMAKE_CURRENT_BINARY_DIR}/openssl-install")
set(OPENSSL_CRYPTO_LIB "${OPENSSL_INSTALL_DIR}/lib/libcrypto.a")
set(OPENSSL_INCLUDE_DIR "${OPENSSL_INSTALL_DIR}/include")
file(MAKE_DIRECTORY "${OPENSSL_INCLUDE_DIR}")

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    set(OPENSSL_MODE_FLAGS "--release")
    set(OPENSSL_OPT_FLAGS "-O3" "-march=native" "-mtune=native" "-DNDEBUG")
else()
    set(OPENSSL_MODE_FLAGS "--debug")
    set(OPENSSL_OPT_FLAGS "-O0" "-g")
endif()

ExternalProject_Add(openssl_ext
    SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/submodules/openssl"
    BINARY_DIR "${OPENSSL_BUILD_DIR}"
    CONFIGURE_COMMAND
        ${CMAKE_COMMAND} -E env "CC=${CMAKE_C_COMPILER}"
        "${CMAKE_CURRENT_SOURCE_DIR}/submodules/openssl/Configure"
        "--prefix=${OPENSSL_INSTALL_DIR}"
        "--libdir=lib"
        no-shared
        no-tests
        no-docs
        no-apps
        no-module
        no-zlib
        ${OPENSSL_MODE_FLAGS}
        ${OPENSSL_OPT_FLAGS}
    BUILD_COMMAND make -j${OPENSSL_BUILD_JOBS} build_sw
    INSTALL_COMMAND make install_dev
    BUILD_BYPRODUCTS "${OPENSSL_CRYPTO_LIB}"
)

add_library(openssl_crypto STATIC IMPORTED)
set_target_properties(openssl_crypto PROPERTIES
    IMPORTED_LOCATION "${OPENSSL_CRYPTO_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
    INTERFACE_LINK_LIBRARIES "${CMAKE_DL_LIBS};Threads::Threads"
)
add_dependencies(openssl_crypto openssl_ext)

add_executable(${PROJECT_NAME} src/main.cpp)
add_dependencies(${PROJECT_NAME} openssl_ext)

target_include_directories(${PROJECT_NAME} PUBLIC include)

target_link_libraries(${PROJECT_NAME} PRIVATE openssl_crypto isal_crypto awslc_wrapper boringssl_wrapper)