# External Infrastructure vs Local Development

## Works 100% Locally (Zero Paid Infrastructure)

Everything in `pooria-network` builds, runs, and passes its full test suite locally on loopback or a LAN with **no external servers, cloud accounts, or paid services**:

- TCP & UDP sockets (IPv4, IPv6, dual-stack)
- Local DNS resolution (`localhost`, `/etc/hosts`, OS resolver)
- HTTP/1.1 client & server
- HTTPS/TLS & WSS using ephemeral local CA certificates generated via the `openssl` CLI (as in `tests/run_tests.sh`)
- WebSocket client & server
- Asynchronous `poll()` event loop, timers, cancellation & backoff
- Connection pooling, streaming & SSE
- Chunked file transfer with SHA-256 verification
- JSON, binary codecs, and PNET v1 framing
- JSON-RPC 2.0 & framed client-server messaging
- LAN service discovery via UDP multicast (`239.255.77.77:47777`) or broadcast on a single subnet
- Local/LAN authoritative multiplayer server, rooms, tick clock & sequencing
- Rate limiting, resource guards & network diagnostics
- All examples and benchmarks

## Features Requiring Externally Hosted Servers or Services

The following capabilities inherently require third-party or self-hosted internet infrastructure beyond a local machine/LAN:

| Feature | Why External Infrastructure Is Required |
|---|---|
| Publicly trusted TLS certificates | Public browsers/clients require certificates signed by a public CA (e.g., Let's Encrypt / ACME DNS or HTTP-01 validation) bound to a public domain name. |
| Public DNS records & authoritative resolution | Global hostname discovery requires a DNS registrar and hosted authoritative DNS zones. |
| NAT traversal (STUN / TURN / ICE) | Peer-to-peer connections across home/mobile NATs and symmetric firewalls require publicly reachable STUN servers for address discovery and TURN relay servers for fallback traffic. |
| Internet-wide service discovery / matchmaking | UDP multicast (`239.255.77.77`) does not cross routers or NATs. Global lobbies and robot/device discovery require an externally hosted registry or signaling server. |
| Dedicated WAN game relay / anti-cheat servers | Low-latency global multiplayer across regions requires publicly reachable regional server hosts. |
| Public reverse proxy, CDN, & DDoS mitigation | `pooria-network` includes basic per-IP/global caps and timeouts, not volumetric L3/L4 DDoS scrubbing or global edge caching. |
| Hosted AI provider endpoints | `NetAI` talks to local servers (e.g., Ollama on `127.0.0.1:11434`) for free; cloud inference APIs require vendor accounts and keys. |
| Mobile push notification gateways (FCM / APNs) | Waking backgrounded mobile apps requires Google FCM or Apple APNs hosted gateways. |
| Email/SMS/OAuth identity providers | External authentication flows require hosted identity providers. |
