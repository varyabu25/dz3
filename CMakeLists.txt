cmake_minimum_required(VERSION 3.16)
project(rsa_oaep_lab CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

add_compile_options(-Wall -Wextra -Wpedantic -Werror)

add_library(rsa_oaep_lib
    src/rsa_oaep.cpp
    src/bench.cpp
)
target_include_directories(rsa_oaep_lib PUBLIC include)
target_link_libraries(rsa_oaep_lib PUBLIC OpenSSL::Crypto Threads::Threads)

add_executable(rsa_oaep_app src/main.cpp)
target_link_libraries(rsa_oaep_app PRIVATE rsa_oaep_lib)

add_executable(rsa_oaep_tests tests/test_rsa_oaep.cpp)
target_link_libraries(rsa_oaep_tests PRIVATE rsa_oaep_lib)

enable_testing()
add_test(NAME rsa_oaep_tests COMMAND rsa_oaep_tests)
