cmake_minimum_required(VERSION 3.16)
project(sovereign_mesh_edge_example C)
set(CMAKE_C_STANDARD 11)

set(SMESH_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../include" CACHE PATH "Path to sovereign_mesh_edge.h")
set(SMESH_LIB_DIR     "${CMAKE_CURRENT_SOURCE_DIR}/../lib"     CACHE PATH "Path to mesh_edge library")

add_executable(example_edge_sensor example_edge_sensor.c)
target_include_directories(example_edge_sensor PRIVATE "${SMESH_INCLUDE_DIR}")
target_link_directories(example_edge_sensor PRIVATE "${SMESH_LIB_DIR}")
target_link_libraries(example_edge_sensor PRIVATE mesh_edge)
