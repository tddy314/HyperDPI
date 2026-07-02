cmake_minimum_required(VERSION 3.16)

project(hyperdpi C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(HYPERSCAN REQUIRED libhs)
pkg_check_modules(DPDK REQUIRED libdpdk)

add_executable(hyperdpi
    src/main.c
    src/dpi_engine.c
    src/parser.c
    src/stats.c
    src/advance/ip_reassembly.c
    src/advance/tcp_reassembly.c
)

target_include_directories(hyperdpi PRIVATE
    include
    ${HYPERSCAN_INCLUDE_DIRS}
)

target_link_libraries(hyperdpi PRIVATE
    ${HYPERSCAN_LIBRARIES}
)

target_compile_options(hyperdpi PRIVATE
    ${HYPERSCAN_CFLAGS_OTHER}
)

target_link_directories(hyperdpi PRIVATE
    ${HYPERSCAN_LIBRARY_DIRS}
)


target_include_directories(hyperdpi PRIVATE
    include
    ${DPDK_INCLUDE_DIRS}
)

target_compile_options(hyperdpi PRIVATE
    ${DPDK_CFLAGS_OTHER}
)

target_link_libraries(hyperdpi PRIVATE
    ${DPDK_LIBRARIES}
)
