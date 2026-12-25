cmake_minimum_required(VERSION 3.30)
project(benchmark-aes VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

file(GLOB CODE_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")

set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_PERF OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(submodules/isa-l_crypto)

add_executable(${PROJECT_NAME} ${CODE_SOURCES})

target_include_directories(${PROJECT_NAME} PUBLIC include)

find_package(OpenSSL REQUIRED)
target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::Crypto isal_crypto)