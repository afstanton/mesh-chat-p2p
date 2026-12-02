use std::fmt;
use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::Bytes;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::error::TransportError;

/// 32-byte Ed25519 device public key identifying a P2P peer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Format as lowercase hex for logs and errors.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in &self.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Short 12-char hex prefix for display.
    pub fn short_hex(&self) -> String {
        self.to_hex().chars().take(12).collect()
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({}..)", self.short_hex())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short_hex())
    }
}

/// Transport kind over which a peer was discovered or connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    InMemory,
    Lan,
    Ble,
    Iroh,
    Tor,
}

/// Local endpoint metadata passed to `MeshTransport::start`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpointInfo {
    pub peer_id: PeerId,
    pub display_name: Option<String>,
    pub lan_addrs: Vec<SocketAddr>,
}

/// Events emitted by a [`crate::MeshTransport`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    /// Unauthenticated peer advertisement (callers must still pass
    /// `expected_peer_id` when connecting).
    Discovered {
        peer_id: PeerId,
        kind: TransportKind,
        addrs: Vec<SocketAddr>,
    },
    Connected {
        peer_id: PeerId,
        kind: TransportKind,
    },
    Disconnected {
        peer_id: PeerId,
        kind: TransportKind,
        reason: String,
    },
    FrameReceived {
        from: PeerId,
        kind: TransportKind,
        /// Credit-gate generation under which this frame was admitted.
        generation: u64,
        frame: Bytes,
    },
}

/// Request parameters for fetching a Bao-verified ciphertext range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobRangeRequest {
    pub blob_hash: [u8; 32],
    pub start_chunk: u64,
    pub chunk_count: u64,
}

/// Signs and verifies handshake challenges binding a transport session to a
/// peer's `device_pk` ([`PeerId`]), and enforces caller-supplied peer
/// admission policy.
pub trait FrameAuthenticator: Send + Sync {
    /// Local device public key.
    fn peer_id(&self) -> PeerId;

    /// Check whether `peer_id` is authorized to establish a session.
    fn authorize_peer(&self, _peer_id: &PeerId) -> Result<(), TransportError> {
        Ok(())
    }

    /// Sign a 32-byte handshake transcript binding the ephemeral transport key.
    fn sign_challenge(&self, transcript: &[u8]) -> Result<[u8; 64], TransportError>;

    /// Verify a peer's 64-byte signature over the 32-byte handshake transcript.
    fn verify_peer_signature(
        &self,
        peer_id: &PeerId,
        transcript: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), TransportError>;
}

/// Default Ed25519 [`FrameAuthenticator`] backed by a device [`SigningKey`].
#[derive(Clone)]
pub struct Ed25519Authenticator {
    signing_key: SigningKey,
}

impl Ed25519Authenticator {
    /// Construct from a 32-byte Ed25519 signing seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct from an existing [`SigningKey`].
    pub fn new(signing_key: SigningKey) -> Self {
        Self { signing_key }
    }
}

impl FrameAuthenticator for Ed25519Authenticator {
    fn peer_id(&self) -> PeerId {
        PeerId(self.signing_key.verifying_key().to_bytes())
    }

    fn sign_challenge(&self, transcript: &[u8]) -> Result<[u8; 64], TransportError> {
        Ok(self.signing_key.sign(transcript).to_bytes())
    }

    fn verify_peer_signature(
        &self,
        peer_id: &PeerId,
        transcript: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), TransportError> {
        let vk = VerifyingKey::from_bytes(&peer_id.0)
            .map_err(|e| TransportError::AuthFailed(format!("invalid peer public key: {e}")))?;
        let sig = Signature::from_bytes(signature);
        vk.verify_strict(transcript, &sig)
            .map_err(|e| TransportError::AuthFailed(format!("invalid handshake signature: {e}")))
    }
}

/// Supplies local Bao-verified blob ranges in response to peer range requests.
///
/// Implementations receive the authenticated requesting [`PeerId`] so they can
/// enforce group-membership or opt-in policies before serving bytes.
#[async_trait]
pub trait BlobRangeResponder: Send + Sync {
    async fn serve_range(
        &self,
        from: PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError>;
}

/// Request parameters for fetching missed MLS `Commit` handshake frames for
/// `group_id` starting at `from_epoch` (inclusive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFetchRequest {
    pub group_id: Vec<u8>,
    pub from_epoch: u64,
}

/// A single cached MLS `Commit` handshake frame paired with its resulting epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEntry {
    pub epoch: u64,
    pub commit_bytes: Bytes,
}

/// Ordered response to a [`CommitFetchRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFetchResponse {
    pub commits: Vec<CommitEntry>,
}

/// Supplies cached MLS `Commit` handshake frames in response to peer catch-up requests.
///
/// Implementations receive the authenticated requesting [`PeerId`] so they can
/// verify group membership before serving commits.
#[async_trait]
pub trait CommitFetchResponder: Send + Sync {
    async fn serve_commits(
        &self,
        from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError>;
}
