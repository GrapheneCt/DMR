cmake_minimum_required(VERSION 3.14)
set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "Vita toolchain")
project(DMR C)
include("${VITASDK}/share/vita.cmake" REQUIRED)

add_executable(DMR DMR/main.c)
target_include_directories(DMR PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/DMR")
target_compile_options(DMR PRIVATE -O2 -Wall -Wextra -Werror -std=gnu11 -mgeneral-regs-only)
target_link_options(DMR PRIVATE -nostdlib -Wl,-q)
target_link_libraries(DMR taihenForKernel_stub taihenModuleUtils_stub)

vita_create_self(DMR.skprx DMR CONFIG exports.yml UNSAFE)
