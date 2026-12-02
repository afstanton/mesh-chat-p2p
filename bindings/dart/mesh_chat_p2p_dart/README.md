# mesh_chat_p2p_dart

Pure-Dart Native Assets (`dart:ffi`) bindings for [`mesh-chat-p2p`](https://crates.io/crates/mesh-chat-p2p).

## Features

- `LanP2pTransport` (Stage 1): Mutually authenticated, ChaCha20Poly1305-encrypted LAN TCP transport with optional mDNS (`_meshchat._tcp.local.`) discovery.
- `IrohP2pTransport` (Stage 2): Internet P2P QUIC transport via `iroh` with NAT hole-punching and configurable relays.
- `TorP2pTransport` (Stage 3): Anonymous v3 `.onion` transport via `arti-client` 0.49 with strict `<56-char-v3>.onion:<port>` validation and mutual Ed25519/X25519 ChaCha20Poly1305 streams.
  - **Bundling & Storage Notes**: Starting in `0.3.0`, the native FFI crate enables `mesh-chat-p2p`'s `tor` feature (`arti-client` 0.49 + `static-sqlite`, MSRV 1.92), which increases native binary size and build time for all consumers. `stateDir` holds Arti's locked onion service key and cannot be shared by two live `TorP2pTransport` instances — always call `dispose()` before reusing a `stateDir`.
- **Direct-to-Isolate Native Port Bridge**: Pushes inbound peer events and frames directly to a Dart `ReceivePort.sendPort.nativePort` (`Dart_PostCObject_DL`) under a generation-tagged `CreditGate`.
- `BleFrameValidator.validate`: Enforces the 512-byte BLE small-frame ceiling.

## Verification

```bash
cd native && cargo test && cd ..
dart analyze --fatal-infos
dart test
```
