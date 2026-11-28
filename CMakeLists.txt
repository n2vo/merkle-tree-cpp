cmake_minimum_required(VERSION 3.20)
project(merkle-tree-cpp VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Help CMake locate Homebrew's OpenSSL on macOS automatically
if(APPLE AND EXISTS "/opt/homebrew/opt/openssl@3")
    list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew/opt/openssl@3")
elseif(APPLE AND EXISTS "/usr/local/opt/openssl@3")
    list(APPEND CMAKE_PREFIX_PATH "/usr/local/opt/openssl@3")
endif()

find_package(OpenSSL 3.0 REQUIRED)

# Reusable MerkleTree library
add_library(merkle_lib STATIC src/MerkleTree.cpp)
target_include_directories(merkle_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(merkle_lib PRIVATE OpenSSL::Crypto)
target_compile_options(merkle_lib PRIVATE -Wall -Wextra -Wpedantic)

# Main CLI demo executable
add_executable(merkle src/main.cpp)
target_link_libraries(merkle PRIVATE merkle_lib)
target_compile_options(merkle PRIVATE -Wall -Wextra -Wpedantic)

# CTest unit test target
enable_testing()
add_executable(test_merkle tests/test_merkle.cpp)
target_link_libraries(test_merkle PRIVATE merkle_lib)
target_compile_definitions(test_merkle PRIVATE UNDEBUG)
target_compile_options(test_merkle PRIVATE -Wall -Wextra -Wpedantic -UNDEBUG)

add_test(NAME MerkleTreeTests COMMAND test_merkle)

