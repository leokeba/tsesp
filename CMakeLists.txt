# tsesp as a library: the portable protocol code in src/ and include/, and
# nothing from firmware/, which is one application of it.
#
# ESP-IDF: list this directory in EXTRA_COMPONENT_DIRS, or put it under a
# project's components/. The component takes its name from the directory,
# so check it out as "tsesp".
#
# Anything else: add_subdirectory() it and link the "tsesp" target, or
# build it on its own with cmake -B build && cmake --build build.
#
# Public API: include/ts_node.h. The other headers work too and are what
# the engine is made of.
include("${CMAKE_CURRENT_LIST_DIR}/tsesp_sources.cmake")

if(ESP_PLATFORM)
    idf_component_register(SRCS ${TSESP_SOURCES} INCLUDE_DIRS "include"
                           LDFRAGMENTS "linker.lf")
else()
    cmake_minimum_required(VERSION 3.16)
    project(tsesp C)
    add_library(tsesp STATIC ${TSESP_SOURCES})
    target_include_directories(tsesp PUBLIC "${TSESP_INCLUDE_DIR}")
    set_target_properties(tsesp PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
endif()

# After idf_component_register: ESP-IDF first reads this file in script mode,
# stops there, and could not run this command.
set_source_files_properties(${TSESP_CRYPTO_SOURCES} PROPERTIES COMPILE_OPTIONS "-O2")
