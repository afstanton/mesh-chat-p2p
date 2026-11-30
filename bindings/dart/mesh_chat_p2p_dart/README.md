# mesh_chat_p2p_dart

Pure-Dart Native Assets (`dart:ffi`) bindings for [`mesh-chat-p2p`](https://crates.io/crates/mesh-chat-p2p).

## Features (Stage 1)

- `LanP2pTransport`: Mutually authenticated, ChaCha20Poly1305-encrypted LAN TCP transport with optional mDNS (`_meshchat._tcp.local.`) discovery.
- **Direct-to-Isolate Native Port Bridge**: Pushes inbound peer events and frames directly to a Dart `ReceivePort.sendPort.nativePort` (`Dart_PostCObject_DL`) under a generation-tagged `CreditGate`.
- `BleFrameValidator.validate`: Enforces the 512-byte BLE small-frame ceiling.

## Verification

```bash
cd native && cargo test && cd ..
dart analyze --fatal-infos
dart test
```
