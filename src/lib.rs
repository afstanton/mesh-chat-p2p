//! Serverless peer-to-peer transport abstraction for encrypted chat frames
//! and Bao-verified blob range transfers.

pub mod ble;
pub mod carrier;
pub mod credits;
pub mod error;
#[cfg(feature = "iroh")]
pub mod iroh_transport;
pub mod lan;
pub mod limits;
#[cfg(feature = "tor")]
pub mod tor_transport;
pub mod transport;
pub mod types;
pub mod wire;

pub use ble::{BleLink, validate_ble_frame};
pub use carrier::{CarriedFrame, CarrierCache, CarrierConfig};
pub use credits::{CreditGate, SharedCreditGate};
pub use error::TransportError;
#[cfg(feature = "iroh")]
pub use iroh_transport::{IrohConfig, IrohRelayConfig, IrohTransport};
pub use lan::LanTransport;
#[cfg(feature = "tor")]
pub use tor_transport::{TorConfig, TorTransport, parse_onion_addr};
pub use transport::{InMemoryHub, InMemoryTransport, MeshTransport};
pub use types::{
    BlobRangeRequest, BlobRangeResponder, CommitEntry, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, Ed25519Authenticator, FrameAuthenticator, PeerEndpointInfo, PeerEvent,
    PeerId, TransportKind,
};

/// Derives a domain-separated 32-byte seed for Tor transport identity from a
/// master P2P seed so Tor mode does not share a linkable `PeerId` with LAN or
/// Iroh transports.
pub fn derive_tor_seed(master_p2p_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("mesh-chat-p2p:tor-peer-seed:v1", master_p2p_seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_tor_seed_is_deterministic_and_distinct_from_master() {
        let master = [0x42u8; 32];
        let other = [0x43u8; 32];
        let tor_a = derive_tor_seed(&master);
        let tor_b = derive_tor_seed(&master);
        let tor_other = derive_tor_seed(&other);

        assert_eq!(tor_a, tor_b);
        assert_ne!(tor_a, master);
        assert_ne!(tor_a, tor_other);
        assert_eq!(
            tor_a,
            [
                0x0a, 0xdd, 0x27, 0xeb, 0x42, 0x67, 0x65, 0x3e, 0x45, 0x1c, 0xb8, 0x42, 0xdf, 0xca,
                0xc8, 0x0a, 0x2b, 0x4e, 0xa2, 0xd0, 0x8c, 0xfe, 0xe8, 0x48, 0xf9, 0x42, 0x2e, 0x48,
                0x06, 0xa4, 0x2f, 0xf1,
            ]
        );

        let master_id = Ed25519Authenticator::from_seed(master).peer_id();
        let tor_id = Ed25519Authenticator::from_seed(tor_a).peer_id();
        assert_ne!(master_id, tor_id);
    }
}
