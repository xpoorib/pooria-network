# POORIA Ecosystem Integrations

Each integration matches the verified architecture of its companion repository in `xpoorib/`.

## POORIA Web (`pooria-web`)

- **C API**: `pn_http.h`, `pn_ws.h`, `pn_stream.h`, `pn_ratelimit.h` — HTTP/1.1 & HTTPS server with `:param` routing, query parsing, middleware hooks, default security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`), WebSocket/WSS upgrade, SSE formatting, and per-IP sliding-window rate limits.
- **POORIA module**: `lib/NetWeb.pooria` — `default_security_headers()`, `json_response()`, `sse_chunk()`, `match_route()`.

## POORIA Game (`pooria-game` — C17 + raylib + Box2D)

- **C API**: Link `libpoorianet.a` via `CMakeLists.txt` (`add_subdirectory(pooria-network)`). Use `pn_multiplayer.h` and `pn_discovery.h` for host-authoritative UDP rooms, MTU-safe packet headers (`1200 B` max payload), RFC 1982 wrap-safe sequence/ack bitfields, RTT/jitter tracking, fixed-rate simulation ticks, and zero-infrastructure LAN server discovery.
- **POORIA module**: `lib/NetGame.pooria` — sequence comparison and room lobby state helpers.

## POORIA Mobile (`pooria-mobile` — `libpooria.so`, Android arm64-v8a)

- **C API**: Cross-compile `libpoorianet.a` for `arm64-v8a` with OpenSSL (`POORIA_TLS_LINK_OPENSSL=1`) for TLS 1.2/1.3 certificate verification, custom CA pinning, background-safe cancellation tokens (`pn_cancel_t`), connection pooling across requests, CSPRNG-jittered exponential backoff (`pn_backoff_t`), and resumable SHA-256-verified asset downloads (`pn_filetransfer.h`).
- **POORIA module**: `lib/NetMobile.pooria` — retry policy metadata and offline request queue envelopes.

## POORIA AI (`pooria-ai`)

- **C API**: Use `pn_http.h` + `pn_pool.h` + `pn_stream.h` (`pn_sse_parser_*`) for pooled HTTPS provider connections, token streaming with backpressure, cancellation of in-flight generations, retry backoff on HTTP `429`/`5xx`, and `pn_rpc.h` for JSON-RPC 2.0 tool-call envelopes.
- **POORIA module**: `lib/NetAI.pooria` — `extract_sse_tokens()` and `tool_call_rpc()`.

## POORIA Robotics (`pooria-robotics` — POSIX C11 native + `.pooria` layer)

- **C API**: Link `libpoorianet.a` in the native layer for low-latency UDP telemetry/command packets, PNET v1 binary framing with IEEE CRC-32 (`pn_binary.h`), LAN beacon discovery (`pn_discovery.h`, `_pooria-robot._udp`), heartbeat timeouts, and token-bucket control-loop rate limiting.
- **POORIA module**: `lib/NetRobotics.pooria` — `encode_telemetry()` (byte-compatible with `pn_binary.h`), `watchdog_expired()`, and `robot_beacon()`.
