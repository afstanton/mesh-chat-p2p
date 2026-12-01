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
pub use transport::{InMemoryHub, InMemoryTransport, MeshTransport};
pub use types::{
    BlobRangeRequest, BlobRangeResponder, CommitEntry, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, Ed25519Authenticator, FrameAuthenticator, PeerEndpointInfo, PeerEvent,
    PeerId, TransportKind,
};
