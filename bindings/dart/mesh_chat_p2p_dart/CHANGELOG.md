## 0.3.3

- Unblocked `aarch64-apple-ios` builds by enabling `mesh-chat-p2p`'s `tor` feature only on non-iOS targets (`arti-client 0.49` / `tor-memquota 0.49` -> `sysinfo 0.38.4` does not compile on iOS).
- Added iOS C ABI stubs in `tor_ffi.rs` returning `MESH_P2P_ERR_PROTOCOL` with a descriptive error while keeping `TorP2pTransport.deriveTorSeed` (pure BLAKE3) available on all targets including iOS.

## 0.3.2

- Upgraded native dependency to `mesh-chat-p2p 0.3.2` (0700 Tor state/cache directory creation with symlink rejection, byte-bounded per-session chat queue, and `derive_tor_seed`).
- Added `TorP2pTransport.deriveTorSeed` for domain-separated Tor peer identity derivation. `TorP2pTransport.create` does not auto-derive seeds; callers opt in by passing `TorP2pTransport.deriveTorSeed(masterSeed)`, which changes the Tor `PeerId` for existing deployments.

## 0.3.1

- Upgraded native dependency to `mesh-chat-p2p 0.3.1` (tracks public `TorTransport` handles on `Drop` and raises the Tor encrypted record receive ceiling to 4 MiB for `fetchCommits`).
- Fixed `TorP2pTransport.start()` so startup/timeout failures return on a single future chain without leaking unhandled zone errors.

## 0.3.0

- Upgraded native dependency to `mesh-chat-p2p 0.3.0` with the `tor` feature enabled (`arti-client 0.49` + `static-sqlite`, MSRV 1.92; increases native binary size and build time for all consumers).
- Added `TorP2pTransport` (`parseOnionAddr`, single-flight `start` with timeout, cached `localOnionAddr`, fail-fast `connect`, `sendFrame`, `setGroupCommitPeers`, `cacheCommit`, `fetchCommits`, `grantCredits`, `shutdown`, `dispose`) and `P2pTransportKind.tor`.
- Automated Dart tests verify wire tags, address/argument validation, pre-start guards, and disposal lifecycle offline without requiring a live Tor network.

## 0.2.0

- Upgraded native dependency to `mesh-chat-p2p 0.2.0`.
- Added `IrohP2pTransport` (`IrohRelayMode`, `endpointIdHex`, `endpointAddrJson`, `connectPeer`, `sendFrame`, `setGroupCommitPeers`, `cacheCommit`, `fetchCommits`) and `P2pTransportKind.iroh`.
- Added `P2pCarrierCache` (`enqueueForPeer`, binary `peekForPeer`, `confirmDelivered`, `purgePeerInGroup`, `purgeGroup`, `pruneExpired`, `cacheCommit`, `commitsFromEpoch`) and `CarriedFrame` / `CommitEntry`.
- Added `LanP2pTransport.setGroupCommitPeers`, `LanP2pTransport.cacheCommit`, and `LanP2pTransport.fetchCommits`.

## 0.1.0

- Initial Stage 1 Dart Native Assets bindings for `mesh-chat-p2p 0.1.0`:
  - `LanP2pTransport` with `Dart_PostCObject_DL` event streaming and generation-tagged `registerGeneration` / `grantCredits` backpressure.
  - `BleFrameValidator` (512-byte small-frame ceiling).
