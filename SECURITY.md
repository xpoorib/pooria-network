# Security Policy

## Threat Model & Defaults

`pooria-network` is built with secure-by-default settings for untrusted network peers:

1. **TLS & Cryptography**
   - Uses OpenSSL 3.x (`libssl` / `libcrypto`) exclusively for TLS 1.2/1.3, SHA-1 (RFC 6455 WebSocket handshake only), SHA-256 (file integrity), and CSPRNG (`RAND_bytes`).
   - No custom cryptographic algorithms are implemented.
   - Minimum protocol version is **TLS 1.2**; legacy renegotiation is disabled; only strong AEAD cipher suites are configured for TLS 1.2 (TLS 1.3 suites use OpenSSL defaults).
   - Certificate chain validation (`SSL_VERIFY_PEER`) and hostname / IP SAN verification (`X509_VERIFY_PARAM_set1_host` / `set1_ip_asc` with `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`) are **ON by default**.
   - `insecure_skip_verify` is strictly opt-in and must never be used in production.
   - If the OpenSSL runtime library is unavailable, TLS calls fail closed with `PN_ERR_TLS_UNAVAILABLE` — never downgrading to plaintext.

2. **Input & Protocol Validation**
   - URL scheme allow-list: `http://`, `https://`, `ws://`, `wss://`.
   - Control characters, NUL bytes, and CR/LF are rejected in URLs, HTTP methods, header names, and header values to prevent request smuggling and header injection.
   - Strict UTF-8 validation (rejects overlong sequences, UTF-16 surrogates, code points > `U+10FFFF`) on JSON input, binary strings, and WebSocket text frames.
   - Strict canonical RFC 4648 Base64 decoding.

3. **Resource Limits (Denial-of-Service Defense)**
   - HTTP headers: `64 KiB` / `128` headers max.
   - HTTP body: `16 MiB` default max.
   - HTTP redirects: `8` max.
   - WebSocket frame: `4 MiB`; assembled message: `16 MiB` max.
   - JSON input: `16 MiB`; nesting depth: `64` max.
   - RPC / framed messages: `4 MiB` max.
   - File transfer: `512 MiB` default max.
   - UDP multiplayer payloads: `1200 B` (MTU-safe).
   - Server defaults bind to `127.0.0.1` and enforce global (`1024`) and per-IP (`64`) connection caps plus optional sliding-window rate limiting.

4. **File Transfer Safety**
   - Filenames are strictly validated to reject `..`, `.`, `/`, `\`, `:`, control characters, and empty names.
   - Received files are written to a randomized temporary file, hashed with OpenSSL SHA-256, verified against the declared digest, and atomically committed via `rename()`. Invalid or incomplete transfers delete the temporary file.

5. **Process Safety**
   - No `system()`, `popen()`, or shell invocations exist anywhere in this repository.
   - `MSG_NOSIGNAL` / `SO_NOSIGPIPE` prevents unexpected `SIGPIPE` termination.

## Reporting Vulnerabilities

Please report security issues privately through GitHub Security Advisories on `xpoorib/pooria-network` rather than opening a public issue with exploit details.
