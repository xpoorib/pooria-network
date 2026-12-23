cmake_minimum_required(VERSION 3.16)
project(pooria_network VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(POORIA_NET_BUILD_TESTS "Build POORIA Network tests" ON)
option(POORIA_NET_BUILD_EXAMPLES "Build POORIA Network examples" ON)
option(POORIA_NET_BUILD_CLI "Build poorianet CLI" ON)
option(POORIA_NET_BUILD_BENCH "Build POORIA Network benchmarks" ON)

find_package(Threads REQUIRED)
find_package(OpenSSL QUIET)

set(PN_SOURCES
  src/pn_time.c
  src/pn_buffer.c
  src/pn_json.c
  src/pn_binary.c
  src/pn_socket.c
  src/pn_tls_openssl.c
  src/pn_loop.c
  src/pn_ratelimit.c
  src/pn_diag.c
  src/pn_pool.c
  src/pn_stream.c
  src/pn_http.c
  src/pn_ws.c
  src/pn_rpc.c
  src/pn_discovery.c
  src/pn_filetransfer.c
  src/pn_multiplayer.c
  src/pn_server.c
)

add_library(poorianet STATIC ${PN_SOURCES})
target_include_directories(poorianet PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(poorianet PUBLIC _POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)
target_link_libraries(poorianet PUBLIC Threads::Threads m)

if(UNIX AND NOT APPLE)
  target_link_libraries(poorianet PUBLIC dl)
endif()

if(OpenSSL_FOUND)
  target_compile_definitions(poorianet PRIVATE POORIA_TLS_LINK_OPENSSL=1)
  target_link_libraries(poorianet PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(poorianet PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(POORIA_NET_BUILD_CLI)
  add_executable(poorianet_cli src/pn_cli.c)
  set_target_properties(poorianet_cli PROPERTIES OUTPUT_NAME poorianet)
  target_link_libraries(poorianet_cli PRIVATE poorianet)
endif()

if(POORIA_NET_BUILD_EXAMPLES)
  add_executable(ex_http_client examples/http_client/main.c)
  target_link_libraries(ex_http_client PRIVATE poorianet)
  add_executable(ex_chat_server examples/chat/server.c)
  target_link_libraries(ex_chat_server PRIVATE poorianet)
  add_executable(ex_chat_client examples/chat/client.c)
  target_link_libraries(ex_chat_client PRIVATE poorianet)
  add_executable(ex_multiplayer examples/multiplayer/main.c)
  target_link_libraries(ex_multiplayer PRIVATE poorianet)
  add_executable(ex_file_transfer examples/file_transfer/main.c)
  target_link_libraries(ex_file_transfer PRIVATE poorianet)
endif()

if(POORIA_NET_BUILD_BENCH)
  add_executable(bench_net bench/bench_net.c)
  target_link_libraries(bench_net PRIVATE poorianet)
endif()

if(POORIA_NET_BUILD_TESTS)
  enable_testing()
  foreach(t test_core test_net test_proto)
    add_executable(${t} tests/${t}.c)
    target_link_libraries(${t} PRIVATE poorianet)
    add_test(NAME ${t} COMMAND ${t})
  endforeach()
endif()
