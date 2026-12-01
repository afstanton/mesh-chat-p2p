## 0.2.0

- Upgraded native dependency to `mesh-chat-p2p 0.2.0`.
- Added `IrohP2pTransport` (`IrohRelayMode`, `endpointIdHex`, `endpointAddrJson`, `connectPeer`, `sendFrame`, `setGroupCommitPeers`, `cacheCommit`, `fetchCommits`) and `P2pTransportKind.iroh`.
- Added `P2pCarrierCache` (`enqueueForPeer`, binary `peekForPeer`, `confirmDelivered`, `purgePeerInGroup`, `purgeGroup`, `pruneExpired`, `cacheCommit`, `commitsFromEpoch`) and `CarriedFrame` / `CommitEntry`.
- Added `LanP2pTransport.setGroupCommitPeers`, `LanP2pTransport.cacheCommit`, and `LanP2pTransport.fetchCommits`.

## 0.1.0

- Initial Stage 1 Dart Native Assets bindings for `mesh-chat-p2p 0.1.0`:
  - `LanP2pTransport` with `Dart_PostCObject_DL` event streaming and generation-tagged `registerGeneration` / `grantCredits` backpressure.
  - `BleFrameValidator` (512-byte small-frame ceiling).
