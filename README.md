# mesh-chat-p2p

Serverless peer-to-peer transport abstraction for encrypted messaging and Bao-verified blob range transfers.

## Architecture

- **`MeshTransport` trait**: Transport-agnostic async interface for peer discovery (`peer_events`), authenticated frame delivery (`send_frame`), and chunked blob range fetching (`fetch_blob_range`).
- **Stage 1 (implemented)**:
  - `LanTransport`: Mutual Ed25519-authenticated X25519 + ChaCha20Poly1305 encrypted TCP framing on LAN with optional mDNS (`_meshchat._udp.local.`) discovery.
  - `BleFrameGuard` / `BleLink`: Bounded small-frame guard (`<= 512` bytes) for BLE setup/control traffic.
  - `InMemoryTransport` / `InMemoryHub`: Deterministic in-process transport for testing and local prototyping.
  - `CreditGate`: Generation-tagged frame/byte credit budget for bounded async-to-FFI backpressure.

## Verification

```bash
cargo test --all-targets --all-features
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
```
