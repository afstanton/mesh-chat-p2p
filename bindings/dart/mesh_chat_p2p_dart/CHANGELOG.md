## 0.1.0

- Initial Stage 1 Dart Native Assets bindings for `mesh-chat-p2p 0.1.0`:
  - `LanP2pTransport` with `Dart_PostCObject_DL` event streaming and generation-tagged `registerGeneration` / `grantCredits` backpressure.
  - `BleFrameValidator` (512-byte small-frame ceiling).
