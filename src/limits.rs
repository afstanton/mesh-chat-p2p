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
