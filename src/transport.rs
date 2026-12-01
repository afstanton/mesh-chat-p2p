use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{RwLock, broadcast};

use crate::error::TransportError;
use crate::limits::{MAX_FRAME_BYTES, MAX_RANGE_CHUNKS, MAX_RANGE_RESPONSE_BYTES};
use crate::types::{
    BlobRangeRequest, BlobRangeResponder, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, PeerEndpointInfo, PeerEvent, PeerId, TransportKind,
};

/// Transport-agnostic async P2P interface for peer discovery, authenticated
/// frame delivery, and Bao-verified blob range fetching.
#[async_trait]
pub trait MeshTransport: Send + Sync {
    /// Start advertising and discovering peers for `local_id`.
    async fn start(&self, local_id: PeerEndpointInfo) -> Result<(), TransportError>;

    /// Subscribe to peer discovery, connection, and inbound frame events.
    fn peer_events(&self) -> broadcast::Receiver<PeerEvent>;

    /// Send an opaque encrypted frame to `peer`.
    async fn send_frame(&self, peer: &PeerId, frame: Bytes) -> Result<(), TransportError>;

    /// Fetch a Bao-verified ciphertext range from `peer`.
    async fn fetch_blob_range(
        &self,
        peer: &PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError>;

    /// Fetch missed MLS `Commit` handshake frames from `peer`.
    async fn fetch_commits(
        &self,
        _peer: &PeerId,
        _req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        Err(TransportError::Protocol(
            "commit fetch not supported by this transport".to_string(),
        ))
    }
}

struct InMemoryPeerEntry {
    events_tx: broadcast::Sender<PeerEvent>,
    responder: Option<Arc<dyn BlobRangeResponder>>,
    commit_responder: Option<Arc<dyn CommitFetchResponder>>,
}

/// Shared in-process hub connecting multiple [`InMemoryTransport`] peers for
/// deterministic testing and local prototyping.
#[derive(Default)]
pub struct InMemoryHub {
    peers: RwLock<HashMap<PeerId, InMemoryPeerEntry>>,
}

impl InMemoryHub {
    /// Create an empty in-process hub.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Create a new peer transport attached to this hub.
    pub fn register_peer(
        self: &Arc<Self>,
        peer_id: PeerId,
        responder: Option<Arc<dyn BlobRangeResponder>>,
    ) -> InMemoryTransport {
        self.register_peer_with_responders(peer_id, responder, None)
    }

    /// Create a new peer transport attached to this hub with optional blob and commit responders.
    pub fn register_peer_with_responders(
        self: &Arc<Self>,
        peer_id: PeerId,
        responder: Option<Arc<dyn BlobRangeResponder>>,
        commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    ) -> InMemoryTransport {
        let (events_tx, _) = broadcast::channel(256);
        InMemoryTransport {
            peer_id,
            hub: Arc::clone(self),
            events_tx,
            responder,
            commit_responder,
        }
    }

    /// Remove a peer from the hub.
    pub async fn unregister_peer(&self, peer_id: &PeerId) {
        self.peers.write().await.remove(peer_id);
    }
}

/// Deterministic in-process [`MeshTransport`] backed by an [`InMemoryHub`].
pub struct InMemoryTransport {
    peer_id: PeerId,
    hub: Arc<InMemoryHub>,
    events_tx: broadcast::Sender<PeerEvent>,
    responder: Option<Arc<dyn BlobRangeResponder>>,
    commit_responder: Option<Arc<dyn CommitFetchResponder>>,
}

impl InMemoryTransport {
    /// Local peer ID.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }
}

#[async_trait]
impl MeshTransport for InMemoryTransport {
    async fn start(&self, local_id: PeerEndpointInfo) -> Result<(), TransportError> {
        if local_id.peer_id != self.peer_id {
            return Err(TransportError::InvalidArgument(
                "PeerEndpointInfo.peer_id does not match registered peer_id".to_string(),
            ));
        }
        let mut peers = self.hub.peers.write().await;
        if peers.contains_key(&self.peer_id) {
            return Err(TransportError::InvalidArgument(
                "peer already registered in InMemoryHub".to_string(),
            ));
        }
        for (other_id, entry) in peers.iter() {
            let _ = entry.events_tx.send(PeerEvent::Discovered {
                peer_id: self.peer_id,
                kind: TransportKind::InMemory,
                addrs: vec![],
            });
            let _ = self.events_tx.send(PeerEvent::Discovered {
                peer_id: *other_id,
                kind: TransportKind::InMemory,
                addrs: vec![],
            });
        }
        peers.insert(
            self.peer_id,
            InMemoryPeerEntry {
                events_tx: self.events_tx.clone(),
                responder: self.responder.clone(),
                commit_responder: self.commit_responder.clone(),
            },
        );
        Ok(())
    }

    fn peer_events(&self) -> broadcast::Receiver<PeerEvent> {
        self.events_tx.subscribe()
    }

    async fn send_frame(&self, peer: &PeerId, frame: Bytes) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: frame.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let peers = self.hub.peers.read().await;
        let target = peers
            .get(peer)
            .ok_or_else(|| TransportError::PeerNotFound(peer.to_hex()))?;
        let _ = target.events_tx.send(PeerEvent::FrameReceived {
            from: self.peer_id,
            kind: TransportKind::InMemory,
            generation: 0,
            frame,
        });
        Ok(())
    }

    async fn fetch_blob_range(
        &self,
        peer: &PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        if req.chunk_count == 0 || req.chunk_count > MAX_RANGE_CHUNKS {
            return Err(TransportError::InvalidArgument(format!(
                "chunk_count must be 1..={MAX_RANGE_CHUNKS}"
            )));
        }
        let responder = {
            let peers = self.hub.peers.read().await;
            let target = peers
                .get(peer)
                .ok_or_else(|| TransportError::PeerNotFound(peer.to_hex()))?;
            target.responder.clone().ok_or_else(|| {
                TransportError::Protocol("peer has no blob range responder".to_string())
            })?
        };
        let bytes = responder.serve_range(self.peer_id, req).await?;
        if bytes.len() > MAX_RANGE_RESPONSE_BYTES {
            return Err(TransportError::TooLarge {
                size: bytes.len(),
                max: MAX_RANGE_RESPONSE_BYTES,
            });
        }
        Ok(bytes)
    }

    async fn fetch_commits(
        &self,
        peer: &PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let _ = crate::wire::encode_commit_fetch_req(&req)?;
        let responder = {
            let peers = self.hub.peers.read().await;
            let target = peers
                .get(peer)
                .ok_or_else(|| TransportError::PeerNotFound(peer.to_hex()))?;
            target.commit_responder.clone().ok_or_else(|| {
                TransportError::Protocol("peer has no commit fetch responder".to_string())
            })?
        };
        let resp = responder.serve_commits(self.peer_id, req.clone()).await?;
        let _ = crate::wire::encode_commit_fetch_resp(&resp)?;
        crate::wire::validate_commit_fetch_resp(&resp, req.from_epoch)?;
        Ok(resp)
    }
}
