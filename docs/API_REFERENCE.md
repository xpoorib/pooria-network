# API Reference

Include the umbrella header `#include "pooria_net.h"` or individual module headers from `include/`. All functions return `pn_status_t` (`PN_OK == 0`, negative on failure) and populate an optional `pn_error_t *err`.

## C Library Headers

- `pn_types.h` — `pn_status_t`, `pn_error_t`, default limits, safe string helpers (`pn_strlcpy`, `pn_strcasecmp`).
- `pn_time.h` — `pn_now_monotonic_ms/us`, `pn_now_wall_ms`, `pn_deadline_*`, lock-free `pn_cancel_t`, `pn_backoff_t` (`PN_JITTER_NONE`, `PN_JITTER_FULL`, `PN_JITTER_EQUAL`).
- `pn_buffer.h` — `pn_buf_t` (max-capped), `pn_ring_t`, `pn_crc32`, `pn_utf8_valid`, `pn_hex_*`, `pn_base64_*`.
- `pn_json.h` — `pn_json_parse` (depth-limited, strict UTF-8), `pn_json_stringify`, constructors and typed accessors.
- `pn_binary.h` — `pn_bin_writer_t` / `pn_bin_reader_t` (big-endian u8..u64, i32/i64, f32/f64, varint, length-prefixed bytes/UTF-8 strings), `pn_bin_frame_encode/decode` (PNET v1 + CRC-32).
- `pn_socket.h` — `pn_addr_parse/format/is_loopback/is_private/is_multicast`, `pn_dns_resolve/reverse`, `pn_tcp_listen/accept/connect/send_all/recv_some/recv_exact`, `pn_udp_open/bind/set_broadcast/join_multicast/sendto/recvfrom`, `pn_sock_wait`, `pn_wake_pair`.
- `pn_tls.h` — `pn_tls_config_default_client/server`, `pn_tls_ctx_create/free`, `pn_tls_connect/accept/read/write_all/close`, `pn_tls_version/cipher/peer_verified/alpn_selected`, `pn_crypto_random_bytes`, `pn_crypto_sha1`, `pn_crypto_sha256`, `pn_crypto_sha256_file`.
- `pn_loop.h` — `pn_loop_create/destroy`, `pn_loop_watch/modify/unwatch`, `pn_loop_add_timer/cancel_timer`, `pn_loop_post`, `pn_loop_tick/run/stop`.
- `pn_pool.h` — `pn_pool_init/destroy`, `pn_pool_acquire/release/discard`, `pn_pool_evict_expired`, `pn_pool_stats`.
- `pn_stream.h` — `pn_stream_init/destroy/write/read/close_write/fail/is_backpressured`, `pn_sse_parser_*`, `pn_sse_format`.
- `pn_http.h` — `pn_url_parse`, `pn_http_headers_*`, `pn_http_do/get/post_json`, `pn_http_query_get`, `pn_http_server_create/route/use/start/stop/destroy`.
- `pn_ws.h` — `pn_ws_connect/accept`, `pn_ws_send_text/binary/ping/pong/close`, `pn_ws_recv`, `pn_ws_compute_accept`.
- `pn_rpc.h` — `pn_rpc_registry_init/register`, `pn_rpc_dispatch_json`, `pn_rpc_build_request`, `pn_rpc_call_tcp`, `pn_rpc_serve_fd`.
- `pn_discovery.h` — `pn_discovery_cache_*`, `pn_discovery_encode_announce/query`, `pn_discovery_parse_packet`, `pn_discovery_announce/query/listen_once`.
- `pn_filetransfer.h` — `pn_ft_validate_name`, `pn_ft_safe_join`, `pn_ft_send_file`, `pn_ft_recv_file`.
- `pn_multiplayer.h` — `pn_mp_seq_greater`, `pn_mp_link_*`, `pn_mp_encode/decode`, `pn_mp_lobby_*`, `pn_mp_create_room/join_room/leave_room/reap_stale`, `pn_mp_clock_*`.
- `pn_server.h` — `pn_msg_send/recv`, `pn_msg_server_create/start/stop/destroy/broadcast`.
- `pn_ratelimit.h` — `pn_bucket_*`, `pn_ratelimit_*`, `pn_guard_*`.
- `pn_diag.h` — `pn_diag_*`, `pn_diag_probe`, `pn_diag_probe_json`.

## POORIA 0.1.0 Modules (`lib/`)

- `lib/NetCore.pooria` — `version`, `is_allowed_scheme`, `has_crlf`, `is_safe_filename`, `backoff_delay_ms`, `frame_encode`, `tcp_send_text`.
- `lib/NetHTTP.pooria` — `request`, `get_json`, `post_json`, `is_retryable_status`, `parse_sse`.
- `lib/NetRPC.pooria` — `build_request`, `build_notification`, `build_result`, `build_error`, `parse_response`.
- `lib/NetDiscovery.pooria` — `encode_announce`, `encode_query`, `parse_beacon`.
- `lib/NetGame.pooria` — `seq_greater`, `new_room`, `join_room`, `player_count`.
- `lib/NetWeb.pooria` — `default_security_headers`, `json_response`, `sse_chunk`, `match_route`.
- `lib/NetMobile.pooria` — `retry_policy`, `next_retry_ms`, `queue_item`.
- `lib/NetAI.pooria` — `extract_sse_tokens`, `tool_call_rpc`.
- `lib/NetRobotics.pooria` — `encode_telemetry`, `watchdog_expired`, `robot_beacon`.

## CLI (`build/poorianet`)

- `poorianet version` — Prints framework version.
- `poorianet capabilities` — JSON capability & TLS backend report.
- `poorianet dns <host> [port]` — IPv4/IPv6 DNS resolution with timing.
- `poorianet probe <host> <port> [--tls] [--ca <file>]` — DNS + TCP + optional TLS diagnostic probe.
- `poorianet http-get <url> [--ca <file>] [--timeout <ms>]` — HTTP/HTTPS GET with verification ON.
- `poorianet ws-send <ws-url> <message> [--ca <file>]` — Send a WebSocket/WSS text frame and print reply.
- `poorianet sha256 <file>` — Stream OpenSSL SHA-256 digest of a file.
