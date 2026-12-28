# POORIA Network

Official networking framework for the [POORIA](https://github.com/xpoorib/pooria-language) programming language.

`pooria-network` (`v0.1.0`) provides a reusable, zero-paid-infrastructure C11 networking library (`libpoorianet.a` / `libpoorianet.so`), a standalone CLI (`poorianet`), and stock-POORIA `.pooria` modules with integrations for **POORIA Web**, **POORIA Game**, **POORIA Mobile**, **POORIA AI**, and **POORIA Robotics**.

## Existing POORIA Networking & Concurrency Audit

Inspected directly from `xpoorib/pooria-language` (`pooria 0.1.0`):

- **Sockets (`Net.pooria`, `src/net.c`)**: blocking IPv4/IPv6 TCP sockets only, with millisecond timeouts via `select()`. No UDP, no dual-stack option, no non-blocking mode, no multicast/broadcast.
- **HTTP (`HTTP.pooria`, `src/http.c`)**: blocking HTTP/HTTPS client delegating to system `curl` via argv `fork+exec` (no shell), second-granularity timeout, no connection pooling, no streaming bodies, no TLS configuration surface, no HTTP server.
- **Concurrency (`docs/ASYNC_RUNTIME.md`)**: single-threaded stack VM; no `async`/`await`, no event loop, no timers, no threads.
- **Serialization**: `JSON.pooria` (depth-limited UTF-8 JSON) and `Binary.pooria` (fixed-width int/float encoding, IEEE CRC-32, hex, Base64).

`pooria-network` fills these gaps honestly without modifying `pooria-language` or faking async keywords. Native runtimes (`pooria-game`, `pooria-mobile`, `pooria-robotics`, future `pooria-language` native bindings) link `libpoorianet.a` directly, while stock `por 0.1.0` programs use `lib/*.pooria` today.

## Capabilities

| Subsystem | Header / Module | Status |
|---|---|---|
| TCP & UDP sockets (IPv4, IPv6, dual-stack, multicast, broadcast) | `pn_socket.h` | Implemented & tested |
| DNS resolution & reverse lookup | `pn_socket.h` | Implemented & tested |
| HTTP/1.1 client & server (routing, params, query, middleware, chunked, keep-alive) | `pn_http.h`, `lib/NetHTTP.pooria` | Implemented & tested |
| HTTPS & TLS 1.2/1.3 (OpenSSL 3.x linked or `dlopen`, cert + hostname verify ON) | `pn_tls.h` | Implemented & tested |
| WebSocket & WSS (RFC 6455 client/server, masking, fragmentation, ping/pong) | `pn_ws.h` | Implemented & tested |
| Asynchronous event loop (`poll()`, timers, wake pipe, cross-thread tasks) | `pn_loop.h` | Implemented & tested |
| Connection pooling (per-origin, idle TTL, health check, eviction) | `pn_pool.h` | Implemented & tested |
| Timeouts, cancellation tokens & exponential backoff with CSPRNG jitter | `pn_time.h`, `lib/NetCore.pooria` | Implemented & tested |
| Backpressured byte streams & Server-Sent Events (SSE) | `pn_stream.h`, `lib/NetHTTP.pooria` | Implemented & tested |
| Chunked file transfer (SHA-256 verification, resume, atomic rename, traversal guard) | `pn_filetransfer.h` | Implemented & tested |
| Strict depth-limited JSON & big-endian binary codec with PNET/CRC-32 framing | `pn_json.h`, `pn_binary.h`, `lib/NetCore.pooria` | Implemented & tested |
| JSON-RPC 2.0 & PNET-framed RPC server/client | `pn_rpc.h`, `lib/NetRPC.pooria` | Implemented & tested |
| LAN UDP multicast/broadcast service discovery (`pooria-disc-v1`) | `pn_discovery.h`, `lib/NetDiscovery.pooria` | Implemented & tested |
| Client-server framed messaging & broadcast server | `pn_server.h` | Implemented & tested |
| Multiplayer primitives (rooms, wrap-safe seq/ack bitfield, RTT/jitter, fixed tick) | `pn_multiplayer.h`, `lib/NetGame.pooria` | Implemented & tested |
| Rate limiting (token bucket, sliding window) & resource guards (global/per-IP caps) | `pn_ratelimit.h` | Implemented & tested |
| Network diagnostics (DNS/TCP/TLS probe, latency p50/p95/p99/jitter, JSON report) | `pn_diag.h` | Implemented & tested |

## Security Defaults

- **No custom cryptography**: TLS 1.2/1.3, SHA-1 (RFC 6455 handshake only), SHA-256, and CSPRNG come exclusively from OpenSSL 3.x (`libssl`/`libcrypto`). IEEE CRC-32 is used solely for non-cryptographic framing integrity.
- **Certificate verification ON by default**: SNI, X.509 chain validation, and hostname/IP SAN matching (`X509_VERIFY_PARAM`) are enabled on every TLS client connection. `insecure_skip_verify` is explicit opt-in only.
- **TLS 1.2 minimum**, strong AEAD cipher suites, legacy renegotiation disabled.
- **Strict input validation & bounds**: URL scheme allow-list (`http`, `https`, `ws`, `wss`), CR/LF/control-char rejection against HTTP smuggling/injection, header/body/frame/JSON-depth/file-size limits, strict UTF-8 validation, path-traversal rejection, and atomic temp-file+rename on file receive.
- **Zero shell execution** anywhere in the library or CLI.

See [SECURITY.md](SECURITY.md) for the full security model.

## Build, Test & Benchmark

Requires a C11 compiler (`gcc` or `clang`), `make`, `pthread`, and OpenSSL 3.x runtime (`libssl3`) or dev headers (`libssl-dev`). No paid services or external servers are required.

```sh
make all                                   # builds libpoorianet.a, libpoorianet.so, poorianet CLI, examples
make test                                  # runs C unit, TLS/loop, protocol integration tests + CLI/examples
make test POR=/path/to/pooria-language/por # also executes POORIA 0.1.0 module suite & .pooria examples
make bench                                 # runs localhost performance benchmarks
make sanitize                              # runs tests with ASan + UBSan
```

CMake is also provided (`CMakeLists.txt`) for embedding directly into `pooria-game` or cross-platform builds.

### OpenSSL Build Modes

`Makefile` auto-detects `<openssl/ssl.h>`:
- **Linked mode** (`-DPOORIA_TLS_LINK_OPENSSL=1 -lssl -lcrypto`) when OpenSSL dev headers are installed.
- **Dynamic ABI mode** (`dlopen("libssl.so.3")` / `libcrypto.so.3`) when only runtime OpenSSL libraries are present.

## Quick Start

### CLI

```sh
./build/poorianet capabilities
./build/poorianet dns localhost 80
./build/poorianet probe localhost 443 --tls
./build/poorianet http-get https://example.com
./build/poorianet sha256 README.md
```

### Examples

- `examples/http_client/` — HTTP/HTTPS client with connection pooling, JSON POST & diagnostics (`./build/ex_http_client`)
- `examples/chat/` — Framed TCP/TLS chat room server & client (`./build/ex_chat_server`, `./build/ex_chat_client`)
- `examples/multiplayer/` — Local authoritative UDP multiplayer server, room lobby & 60 Hz clock (`./build/ex_multiplayer`)
- `examples/file_transfer/` — Chunked file transfer with progress callbacks & SHA-256 verification (`./build/ex_file_transfer`)
- `examples/pooria/` — Stock POORIA 0.1.0 demos (`http_demo.pooria`, `rpc_demo.pooria`, `integrations_demo.pooria`)

## Verified Localhost Benchmarks

Measured on Linux x86-64 (`gcc -O2`):

| Benchmark | Result |
|---|---|
| Binary encode (`u32 + f64 + str`) | 27.41 M ops/s |
| JSON parse + stringify roundtrip | 521,333 ops/s |
| PNET frame encode + decode + CRC-32 (256 B) | 754,740 ops/s |
| UDP loopback RTT (64 B) | 303,306 pkt/s (3.3 µs/RTT) |
| Token bucket rate limiter | 33.43 M ops/s |
| HTTP/1.1 keep-alive localhost | 14,069 req/s (0.07 ms/req) |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/API_REFERENCE.md](docs/API_REFERENCE.md)
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) — POORIA Web, Game, Mobile, AI, and Robotics
- [docs/EXTERNAL_INFRASTRUCTURE.md](docs/EXTERNAL_INFRASTRUCTURE.md) — Local vs externally hosted features
- [SECURITY.md](SECURITY.md)
- [CHANGELOG.md](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
