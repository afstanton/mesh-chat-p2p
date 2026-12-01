# mesh-chat-p2p

Serverless peer-to-peer transport abstraction for encrypted messaging and Bao-verified blob range transfers.

## Architecture

- **`MeshTransport` trait**: Transport-agnostic async interface for peer discovery (`peer_events`), authenticated frame delivery (`send_frame`), chunked blob range fetching (`fetch_blob_range`), and epoch-ordered commit catch-up (`fetch_commits`).
- **Stage 1 (implemented)**:
  - `LanTransport`: Mutual Ed25519-authenticated X25519 + ChaCha20Poly1305 encrypted TCP framing on LAN with optional mDNS (`_meshchat._udp.local.`) discovery.
  - `BleFrameGuard` / `BleLink`: Bounded small-frame guard (`<= 512` bytes) for BLE setup/control traffic.
  - `InMemoryTransport` / `InMemoryHub`: Deterministic in-process transport for testing and local prototyping.
  - `CreditGate`: Generation-tagged frame/byte credit budget for bounded async-to-FFI backpressure.
- **Stage 2 (implemented)**:
  - `IrohTransport` (`iroh` feature): Internet P2P QUIC transport via `iroh` with NAT hole-punching, configurable relay/discovery (`IrohRelayConfig`), mutual `FrameAuthenticator` handshake bound to QUIC `EndpointId`s, and per-peer RPC concurrency limits.
  - `CarrierCache`: Standalone in-memory, quota-bounded store-and-forward cache (`16 MiB` total / `2 MiB` per peer / `7d` TTL / `64` commits per group) with per-entry overhead accounting and purge-on-removal helpers.

## Verification

```bash
cargo test --all-targets --all-features
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
```
