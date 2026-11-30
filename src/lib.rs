//! Serverless peer-to-peer transport abstraction for encrypted chat frames
//! and Bao-verified blob range transfers.

pub mod ble;
pub mod credits;
pub mod error;
pub mod lan;
pub mod limits;
pub mod transport;
pub mod types;

pub use ble::{BleLink, validate_ble_frame};
pub use credits::{CreditGate, SharedCreditGate};
pub use error::TransportError;
pub use lan::LanTransport;
pub use transport::{InMemoryHub, InMemoryTransport, MeshTransport};
pub use types::{
    BlobRangeRequest, BlobRangeResponder, Ed25519Authenticator, FrameAuthenticator,
    PeerEndpointInfo, PeerEvent, PeerId, TransportKind,
};
