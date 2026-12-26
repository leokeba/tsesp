# The portable sources, listed once for every build that wraps them: the
# component in CMakeLists.txt beside this file and the firmware's own
# components/tsesp. The host Makefile keeps its own list.
set(TSESP_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/src/blake2s.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/x25519.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/poly1305.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/chacha20poly1305.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/nacl_box.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts2021.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_io.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_noise_stream.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/hpack.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/hpack_tables.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/h2.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/json_stream.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_netmap.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_ctl.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_control.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/stun.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/disco.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_path.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_client.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/derp.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/wireguard.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/nat.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_filter.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_node.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_node_ctl.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/ts_node_net.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/tsesp_selftest.c"
)
# Where the time goes. ESP-IDF builds with -Og unless told otherwise, and a
# plain CMake build with no build type gets -O0; both cost them
# speed, -O0 several times over. Set these on the sources, after the
# target is declared, so they win over the project's own level.
set(TSESP_CRYPTO_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/src/blake2s.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/x25519.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/poly1305.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/chacha20poly1305.c"
    "${CMAKE_CURRENT_LIST_DIR}/src/nacl_box.c"
)
set(TSESP_INCLUDE_DIR "${CMAKE_CURRENT_LIST_DIR}/include")
