cmake_minimum_required(VERSION 3.16)
project(calc LANGUAGES C)

option(BUILD_TESTING "Build tests" ON)

add_library(calc STATIC src/calc.c)
target_include_directories(calc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(BUILD_TESTING AND NOT CMAKE_CROSSCOMPILING)
  enable_testing()
  add_executable(test_calc tests/test_calc.c)
  target_link_libraries(test_calc PRIVATE calc)
  add_test(NAME test_calc COMMAND test_calc)
endif()
