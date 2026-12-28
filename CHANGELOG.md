# Changelog

All notable changes to `pooria-network` are documented here.

## [0.1.0] - 2026-12-23

### Added
- Core C11 networking library (`libpoorianet.a`, `libpoorianet.so`) with zero custom cryptography:
  - TCP/UDP sockets with IPv4, IPv6, dual-stack, multicast, broadcast, and non-blocking modes.
  - DNS resolution and reverse lookup (`getaddrinfo` / `getnameinfo`).
  - OpenSSL 3.x TLS 1.2/1.3 backend (both direct `-lssl -lcrypto` link and `dlopen` ABI modes) with cert + hostname/IP verification ON by default, SNI, ALPN, mTLS, `EVP_sha1`, `EVP_sha256`, and `RAND_bytes`.
  - HTTP/1.1 & HTTPS client (keep-alive pooling, redirects, chunked encoding, streaming callback, diagnostics) and server (routing with `:param`, query parsing, middleware, security headers, rate limiting, HTTPS).
  - RFC 6455 WebSocket & WSS client/server (masking, fragmentation, ping/pong, strict UTF-8 & size limits).
  - `poll()`-based asynchronous event loop with timers, wake pipe, and thread-safe task queue.
  - Thread-safe connection pool with TTL, health check, and eviction.
  - Monotonic deadlines, lock-free cancellation tokens, and exponential backoff with CSPRNG jitter.
  - Backpressured thread-safe byte stream and SSE parser/formatter.
  - Chunked file transfer with SHA-256 integrity check, resume offset, atomic rename, and traversal protection.
  - Strict depth-limited JSON parser/serializer and big-endian binary codec with PNET v1 CRC-32 framing.
  - JSON-RPC 2.0 & PNET-framed RPC interfaces.
  - LAN UDP multicast/broadcast service discovery (`pooria-disc-v1`).
  - Framed client-server messaging & broadcast server.
  - Multiplayer networking primitives (rooms, RFC 1982 wrap-safe sequence/ack bitfield, RTT/jitter estimator, fixed-rate clock).
  - Rate limiting (token bucket, sliding window) and global/per-IP resource guards.
  - Network diagnostics (probe timing, p50/p95/p99/jitter histogram, JSON report).
- Standalone CLI `poorianet` (`version`, `capabilities`, `dns`, `probe`, `http-get`, `ws-send`, `sha256`).
- Stock POORIA 0.1.0 modules (`lib/NetCore.pooria`, `NetHTTP.pooria`, `NetRPC.pooria`, `NetDiscovery.pooria`, `NetGame.pooria`, `NetWeb.pooria`, `NetMobile.pooria`, `NetAI.pooria`, `NetRobotics.pooria`).
- Examples for HTTP client, chat server/client, local multiplayer, file transfer, and POORIA `.pooria` demos.
- Localhost integration tests (C + ephemeral OpenSSL CA + ASan/UBSan + real `por 0.1.0` suite), benchmarks, documentation, and GitHub Actions CI/Release workflows.
