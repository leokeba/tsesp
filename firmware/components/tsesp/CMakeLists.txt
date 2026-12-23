# Wraps the portable protocol code at the repository root, from the same
# list the root component uses. Nothing here is ESP-specific: if a file in
# ../../../src stops compiling for xtensa, it has picked up a host
# dependency it should not have.
include("${CMAKE_CURRENT_LIST_DIR}/../../../tsesp_sources.cmake")

idf_component_register(
    SRCS ${TSESP_SOURCES}
    INCLUDE_DIRS "${TSESP_INCLUDE_DIR}"
    LDFRAGMENTS "${CMAKE_CURRENT_LIST_DIR}/../../../linker.lf"
    KCONFIG "${CMAKE_CURRENT_LIST_DIR}/../../../Kconfig"
)
