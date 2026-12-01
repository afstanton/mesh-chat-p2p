/// Maximum wire size for an encrypted MLS Welcome or P2P frame (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum wire size for a standard chat/control frame (256 KiB).
pub const MAX_STD_FRAME_BYTES: usize = 256 * 1024;

/// Maximum payload size allowed over BLE small-frame transport (512 bytes).
///
/// Larger payloads (MLS Welcomes, history offers, and blobs) must use LAN or
/// internet P2P transports.
pub const MAX_BLE_FRAME_BYTES: usize = 512;

/// Maximum number of 16 KiB Bao chunks requested in a single range fetch.
pub const MAX_RANGE_CHUNKS: u64 = 64;

/// Maximum wire size for a serialized blob range response (2 MiB).
pub const MAX_RANGE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum wire size for a peer handshake message (4 KiB).
pub const MAX_HANDSHAKE_BYTES: usize = 4096;

/// Default in-flight frame credit budget across FFI/port boundaries.
pub const DEFAULT_CREDIT_FRAMES: usize = 64;

/// Default in-flight byte credit budget across FFI/port boundaries (8 MiB).
pub const DEFAULT_CREDIT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum concurrent authenticated LAN peer sessions.
pub const MAX_CONCURRENT_SESSIONS: usize = 128;

/// Maximum concurrent in-flight inbound LAN handshakes.
pub const MAX_PENDING_HANDSHAKES: usize = 32;

/// Maximum UTF-8 byte length of an error message returned to a peer.
pub const MAX_PEER_ERROR_BYTES: usize = 256;

/// mDNS service type advertised and browsed by Stage 1 LAN discovery.
pub const MDNS_SERVICE_TYPE: &str = "_meshchat._tcp.local.";

/// Default global byte quota for group-member carrier caching (16 MiB).
pub const CARRIER_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Default per-peer byte quota for group-member carrier caching (2 MiB).
pub const CARRIER_MAX_PER_PEER_BYTES: usize = 2 * 1024 * 1024;

/// Default retention TTL for carried frames and cached commits (7 days).
pub const CARRIER_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum byte length of a group identifier in carrier/commit-fetch requests.
pub const CARRIER_MAX_GROUP_ID_BYTES: usize = 64;

/// Maximum number of recent MLS commits retained per group for catch-up.
pub const CARRIER_MAX_COMMITS_PER_GROUP: usize = 64;

/// Maximum number of commits returned in a single `CommitFetchResponse`.
pub const MAX_COMMIT_FETCH_COUNT: usize = 64;

/// Maximum serialized wire size of a `CommitFetchResponse` (4 MiB).
pub const MAX_COMMIT_FETCH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// ALPN protocol identifier used by Stage 2 `iroh` P2P sessions.
pub const MESH_CHAT_IROH_ALPN: &[u8] = b"mesh-chat/p2p/2";

/// Maximum concurrent inbound RPCs processed per authenticated `iroh` peer.
pub const MAX_CONCURRENT_RPCS_PER_PEER: usize = 16;

/// Fixed per-entry metadata overhead charged by `CarrierCache` against quotas.
pub const CARRIER_ENTRY_OVERHEAD_BYTES: usize = 160;

/// Maximum distinct groups tracked in `CarrierCache::commits_by_group`.
pub const CARRIER_MAX_GROUPS: usize = 256;
