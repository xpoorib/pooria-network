# Architecture

`pooria-network` is organized into layered, minimal C11 modules under `include/` and `src/`, paired with pure-POORIA companion modules under `lib/`.

## Layer Diagram

```
┌─────────────────────────────────────────────────────────────────────────┐
│ POORIA Ecosystem Modules (lib/*.pooria)                                    │
│  NetWeb  │  NetGame  │  NetMobile  │  NetAI  │  NetRobotics             │
│  NetHTTP │  NetRPC   │  NetDiscovery         │  NetCore                 │
├─────────────────────────────────────────────────────────────────────────┤
│ Application & Protocol Layer (C11)                                      │
│  pn_http (HTTP/1.1, HTTPS, Router, MW)  │  pn_ws (RFC 6455, WSS)        │
│  pn_rpc  (JSON-RPC 2.0, PNET frames)    │  pn_filetransfer (SHA-256)    │
│  pn_discovery (UDP LAN beacons)         │  pn_multiplayer (seq/ack)     │
│  pn_server (framed broadcast server)    │  pn_cli (poorianet binary)    │
├─────────────────────────────────────────────────────────────────────────┤
│ Reliability, Concurrency & Observability Layer                          │
│  pn_loop (poll event loop, timers, wakefd)  │  pn_pool (conn pool)      │
│  pn_stream (ring + backpressure + SSE)      │  pn_ratelimit + guard     │
│  pn_diag (latency percentiles, probe)       │  pn_time (cancel/backoff) │
├─────────────────────────────────────────────────────────────────────────┤
│ Codec & Serialization Layer                                             │
│  pn_json (strict UTF-8, depth-limited)  │  pn_binary (BE, varint, PNET) │
│  pn_buffer (capped buf, ring, CRC-32, Base64, hex, UTF-8)               │
├─────────────────────────────────────────────────────────────────────────┤
│ Transport & Cryptography Layer                                          │
│  pn_socket (IPv4/IPv6, dual-stack, DNS, TCP/UDP, multicast, poll wait)  │
│  pn_tls_openssl (OpenSSL 3.x: linked -lssl/-lcrypto OR dlopen ABI)      │
└─────────────────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

1. **`poll()` instead of `select()`**: Avoids POSIX `FD_SETSIZE` stack overflow hazards when handling descriptors >= 1024.
2. **Dual OpenSSL 3.x binding**: Auto-detects `<openssl/ssl.h>` at build time. Links `-lssl -lcrypto` when dev headers are installed, and falls back to `dlopen("libssl.so.3")` / `libcrypto.so.3` when only runtime libraries exist. Both paths execute the real OpenSSL 3.x engine with zero custom crypto.
3. **Wire compatibility between C and POORIA**:
   - `PNET` v1 framing (`[4B 'P','N','E','T'][1B ver][1B type][2B flags][4B len][payload][4B crc32]`) matches byte-for-byte between `src/pn_binary.c` and `lib/NetCore.pooria`.
   - `pooria-disc-v1` JSON beacon schema matches between `src/pn_discovery.c` and `lib/NetDiscovery.pooria`.
   - JSON-RPC 2.0 envelopes match between `src/pn_rpc.c` and `lib/NetRPC.pooria`.
4. **Honest runtime boundaries**: Because stock `pooria 0.1.0` is single-threaded and has no UDP/TLS natives or C FFI, `lib/*.pooria` exposes everything runnable on stock `por`, while native performance/TLS/UDP/async features are provided through `libpoorianet.a`, `libpoorianet.so`, and the `poorianet` CLI.
5. **Bounded memory & explicit errors**: Every buffer, header block, body, JSON document, RPC message, WebSocket frame, and file transfer enforces an explicit byte limit and returns a typed `pn_status_t` plus diagnostic message in `pn_error_t`.
