use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey};
use rand::RngCore;
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use crate::credits::CreditGate;
use crate::error::TransportError;
use crate::limits::{
    MAX_COMMIT_FETCH_RESPONSE_BYTES, MAX_CONCURRENT_RPCS_PER_PEER, MAX_CONCURRENT_SESSIONS,
    MAX_FRAME_BYTES, MAX_PEER_ERROR_BYTES, MAX_PENDING_HANDSHAKES, MAX_RANGE_RESPONSE_BYTES,
    MESH_CHAT_IROH_ALPN,
};
use crate::transport::MeshTransport;
use crate::types::{
    BlobRangeRequest, BlobRangeResponder, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, FrameAuthenticator, PeerEndpointInfo, PeerEvent, PeerId, TransportKind,
};
use crate::wire::{
    decode_blob_range_req, decode_commit_fetch_req, decode_commit_fetch_resp,
    encode_blob_range_req, encode_commit_fetch_req, encode_commit_fetch_resp,
    validate_commit_fetch_resp,
};

const TAG_CHAT_FRAME: u8 = 0x01;
const TAG_BLOB_REQ: u8 = 0x02;
const TAG_COMMIT_FETCH_REQ: u8 = 0x04;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Relay configuration for [`IrohTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum IrohRelayConfig {
    /// Use `iroh`'s default public relays.
    #[default]
    Default,
    /// Use custom relay URLs (for example from a gitignored `app.local.json`).
    Custom(Vec<String>),
    /// Disable relays (direct/local UDP only — useful for offline/CI tests).
    Disabled,
}

/// Configuration for [`IrohTransport`].
///
/// **Privacy Note**: [`IrohConfig::default()`] uses `iroh`'s default public
/// relays ([`IrohRelayConfig::Default`]) and enables public discovery
/// (`enable_discovery: true`), which publishes the endpoint ID and exposes IP /
/// online-timing metadata to relay/discovery servers. Use
/// [`IrohRelayConfig::Disabled`] or custom relays with `enable_discovery: false`
/// when private/direct connectivity is desired, and avoid reusing a persistent
/// `secret_key` across unlinkable contexts.
#[derive(Clone, PartialEq, Eq)]
pub struct IrohConfig {
    /// Optional 32-byte Ed25519 secret key for the `iroh` endpoint.
    /// If `None`, a fresh random key is generated on [`MeshTransport::start`].
    pub secret_key: Option<[u8; 32]>,
    /// Relay configuration.
    pub relay: IrohRelayConfig,
    /// Whether to enable `iroh`'s default discovery / DHT (set `false` in offline tests).
    pub enable_discovery: bool,
    /// ALPN protocol identifier (defaults to [`MESH_CHAT_IROH_ALPN`]).
    pub alpn: Vec<u8>,
}

impl fmt::Debug for IrohConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohConfig")
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("relay", &self.relay)
            .field("enable_discovery", &self.enable_discovery)
            .field("alpn", &self.alpn)
            .finish()
    }
}

impl Drop for IrohConfig {
    fn drop(&mut self) {
        if let Some(ref mut key) = self.secret_key {
            key.zeroize();
        }
    }
}

impl Default for IrohConfig {
    fn default() -> Self {
        Self {
            secret_key: None,
            relay: IrohRelayConfig::Default,
            enable_discovery: true,
            alpn: MESH_CHAT_IROH_ALPN.to_vec(),
        }
    }
}

#[derive(Default)]
struct Lifecycle {
    started: bool,
    endpoint: Option<Endpoint>,
    tasks: Vec<JoinHandle<()>>,
}

struct IrohInner {
    config: IrohConfig,
    auth: Arc<dyn FrameAuthenticator>,
    credits: Arc<CreditGate>,
    blob_responder: Option<Arc<dyn BlobRangeResponder>>,
    commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    events_tx: broadcast::Sender<PeerEvent>,
    sessions: RwLock<HashMap<PeerId, (u64, Connection)>>,
    next_session_id: AtomicU64,
    handshake_sem: Arc<Semaphore>,
    lifecycle: Mutex<Lifecycle>,
}

/// Stage 2 internet P2P [`MeshTransport`] backed by `iroh` (QUIC, NAT
/// hole-punching, relay fallback) with mutual [`FrameAuthenticator`]
/// verification binding each session to the peer's [`PeerId`].
pub struct IrohTransport {
    inner: Arc<IrohInner>,
}

impl Drop for IrohTransport {
    fn drop(&mut self) {
        if let Ok(mut lc) = self.inner.lifecycle.try_lock() {
            for handle in lc.tasks.drain(..) {
                handle.abort();
            }
            if let Some(ep) = lc.endpoint.take() {
                drop(ep);
            }
        }
    }
}

impl IrohTransport {
    /// Construct a new [`IrohTransport`]. Call [`MeshTransport::start`] before connecting.
    pub fn new(
        config: IrohConfig,
        auth: Arc<dyn FrameAuthenticator>,
        credits: Arc<CreditGate>,
        blob_responder: Option<Arc<dyn BlobRangeResponder>>,
        commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(IrohInner {
                config,
                auth,
                credits,
                blob_responder,
                commit_responder,
                events_tx,
                sessions: RwLock::new(HashMap::new()),
                next_session_id: AtomicU64::new(1),
                handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
                lifecycle: Mutex::new(Lifecycle::default()),
            }),
        }
    }

    /// Return the local `iroh` [`EndpointId`] once started.
    pub async fn endpoint_id(&self) -> Result<EndpointId, TransportError> {
        let lc = self.inner.lifecycle.lock().await;
        lc.endpoint
            .as_ref()
            .map(Endpoint::id)
            .ok_or(TransportError::Closed)
    }

    /// Return the local `iroh` [`EndpointAddr`] (EndpointId + direct/relay addresses) once started.
    pub async fn endpoint_addr(&self) -> Result<EndpointAddr, TransportError> {
        let lc = self.inner.lifecycle.lock().await;
        lc.endpoint
            .as_ref()
            .map(Endpoint::addr)
            .ok_or(TransportError::Closed)
    }

    /// Connect to a remote `iroh` peer at `addr` and authenticate its [`PeerId`].
    ///
    /// When `expected_peer_id` is `Some`, rejects any peer whose authenticated
    /// `PeerId` does not match with [`TransportError::EndpointMismatch`].
    pub async fn connect_peer(
        &self,
        addr: EndpointAddr,
        expected_peer_id: Option<PeerId>,
    ) -> Result<PeerId, TransportError> {
        let endpoint = {
            let lc = self.inner.lifecycle.lock().await;
            lc.endpoint.clone().ok_or(TransportError::Closed)?
        };
        let alpn = self.inner.config.alpn.clone();
        let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, endpoint.connect(addr, &alpn))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Protocol(format!("iroh connect failed: {e}")))?;

        let local_ep_id = endpoint.id();
        let remote_ep_id = conn.remote_id();

        let peer_id = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_initiator(
                &conn,
                self.inner.auth.as_ref(),
                local_ep_id,
                remote_ep_id,
                expected_peer_id,
            ),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;

        self.inner.register_session(peer_id, conn).await?;
        Ok(peer_id)
    }

    /// Close all active `iroh` sessions and stop the endpoint.
    pub async fn shutdown(&self) {
        let mut lc = self.inner.lifecycle.lock().await;
        lc.started = false;
        for handle in lc.tasks.drain(..) {
            handle.abort();
        }
        let active: Vec<(PeerId, Connection)> = {
            let mut sessions = self.inner.sessions.write().await;
            sessions.drain().map(|(pid, (_, c))| (pid, c)).collect()
        };
        for (peer_id, conn) in active {
            conn.close(0u32.into(), b"transport shutdown");
            let _ = self.inner.events_tx.send(PeerEvent::Disconnected {
                peer_id,
                kind: TransportKind::Iroh,
                reason: "transport shutdown".to_string(),
            });
        }
        if let Some(ep) = lc.endpoint.take() {
            ep.close().await;
        }
    }
}

#[async_trait]
impl MeshTransport for IrohTransport {
    async fn start(&self, local_id: PeerEndpointInfo) -> Result<(), TransportError> {
        if local_id.peer_id != self.inner.auth.peer_id() {
            return Err(TransportError::InvalidArgument(
                "PeerEndpointInfo.peer_id does not match authenticator peer_id".to_string(),
            ));
        }

        let mut lc = self.inner.lifecycle.lock().await;
        if lc.started {
            return Err(TransportError::InvalidArgument(
                "IrohTransport already started".to_string(),
            ));
        }

        let relay_mode = match &self.inner.config.relay {
            IrohRelayConfig::Default => RelayMode::Default,
            IrohRelayConfig::Disabled => RelayMode::Disabled,
            IrohRelayConfig::Custom(urls) => {
                if urls.is_empty() {
                    return Err(TransportError::InvalidArgument(
                        "custom relay URL list cannot be empty".to_string(),
                    ));
                }
                let mut parsed = Vec::with_capacity(urls.len());
                for raw in urls {
                    let u: RelayUrl = raw.parse().map_err(|e| {
                        TransportError::InvalidArgument(format!("invalid relay URL {raw}: {e}"))
                    })?;
                    parsed.push(u);
                }
                RelayMode::custom(parsed)
            }
        };

        let secret = match self.inner.config.secret_key {
            Some(bytes) => SecretKey::from_bytes(&bytes),
            None => SecretKey::generate(),
        };

        let endpoint = if self.inner.config.enable_discovery {
            Endpoint::builder(presets::N0)
                .secret_key(secret)
                .alpns(vec![self.inner.config.alpn.clone()])
                .relay_mode(relay_mode)
                .bind()
                .await
                .map_err(|e| TransportError::Protocol(format!("iroh bind failed: {e}")))?
        } else {
            Endpoint::builder(presets::Minimal)
                .secret_key(secret)
                .alpns(vec![self.inner.config.alpn.clone()])
                .relay_mode(relay_mode)
                .bind()
                .await
                .map_err(|e| TransportError::Protocol(format!("iroh bind failed: {e}")))?
        };

        let accept_ep = endpoint.clone();
        let inner = Arc::clone(&self.inner);
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                let Ok(permit) = inner.handshake_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let inner_conn = Arc::clone(&inner);
                let local_ep_id = accept_ep.id();
                tokio::spawn(async move {
                    let _permit = permit;
                    let res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                        let conn = incoming.await.map_err(|e| {
                            TransportError::Protocol(format!("iroh incoming failed: {e}"))
                        })?;
                        let remote_ep_id = conn.remote_id();
                        let peer_id = handshake_responder(
                            &conn,
                            inner_conn.auth.as_ref(),
                            local_ep_id,
                            remote_ep_id,
                        )
                        .await?;
                        Ok::<(PeerId, Connection), TransportError>((peer_id, conn))
                    })
                    .await;
                    if let Ok(Ok((peer_id, conn))) = res {
                        let _ = inner_conn.register_session(peer_id, conn).await;
                    }
                });
            }
        });

        lc.endpoint = Some(endpoint);
        lc.tasks.push(accept_task);
        lc.started = true;
        Ok(())
    }

    fn peer_events(&self) -> broadcast::Receiver<PeerEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Queue an encrypted frame on a QUIC unidirectional stream to `peer`.
    ///
    /// Returning `Ok(())` means the frame was accepted into the local QUIC
    /// stream buffer; it does not guarantee end-to-end delivery or ordering
    /// across separate frames (application-level delivery receipts confirm
    /// recipient commit).
    async fn send_frame(&self, peer: &PeerId, frame: Bytes) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: frame.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let conn = {
            let sessions = self.inner.sessions.read().await;
            sessions
                .get(peer)
                .map(|(_, c)| c.clone())
                .ok_or_else(|| TransportError::PeerNotFound(peer.to_hex()))?
        };
        let mut header = [0u8; 5];
        header[0] = TAG_CHAT_FRAME;
        header[1..5].copy_from_slice(&(frame.len() as u32).to_be_bytes());
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut send = conn
                .open_uni()
                .await
                .map_err(|e| std::io::Error::other(format!("open_uni failed: {e}")))?;
            send.write_all(&header)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            send.write_all(&frame)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            send.finish()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(TransportError::Io)?;
        Ok(())
    }

    async fn fetch_blob_range(
        &self,
        peer: &PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        let req_bytes = encode_blob_range_req(&req)?;
        let resp = self
            .inner
            .bi_rpc(peer, TAG_BLOB_REQ, &req_bytes, MAX_RANGE_RESPONSE_BYTES)
            .await?;
        Ok(Bytes::from(resp))
    }

    async fn fetch_commits(
        &self,
        peer: &PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let req_bytes = encode_commit_fetch_req(&req)?;
        let raw = self
            .inner
            .bi_rpc(
                peer,
                TAG_COMMIT_FETCH_REQ,
                &req_bytes,
                MAX_COMMIT_FETCH_RESPONSE_BYTES,
            )
            .await?;
        let resp = decode_commit_fetch_resp(&raw)?;
        validate_commit_fetch_resp(&resp, req.from_epoch)?;
        Ok(resp)
    }
}

impl IrohInner {
    async fn register_session(
        self: &Arc<Self>,
        peer_id: PeerId,
        conn: Connection,
    ) -> Result<(), TransportError> {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let replaced = {
            let mut sessions = self.sessions.write().await;
            if !sessions.contains_key(&peer_id) && sessions.len() >= MAX_CONCURRENT_SESSIONS {
                return Err(TransportError::Backpressure);
            }
            sessions.insert(peer_id, (session_id, conn.clone()))
        };
        if let Some((_, old_conn)) = replaced {
            old_conn.close(0u32.into(), b"replaced");
        }

        let _ = self.events_tx.send(PeerEvent::Connected {
            peer_id,
            kind: TransportKind::Iroh,
        });

        let uni_inner = Arc::clone(self);
        let uni_conn = conn.clone();
        let uni_task = tokio::spawn(async move {
            let reason = match uni_inner.uni_reader_loop(peer_id, uni_conn).await {
                Ok(()) => "connection closed".to_string(),
                Err(e) => e.to_string(),
            };
            let removed = {
                let mut sessions = uni_inner.sessions.write().await;
                if sessions.get(&peer_id).map(|(id, _)| *id) == Some(session_id) {
                    sessions.remove(&peer_id);
                    true
                } else {
                    false
                }
            };
            if removed {
                let _ = uni_inner.events_tx.send(PeerEvent::Disconnected {
                    peer_id,
                    kind: TransportKind::Iroh,
                    reason,
                });
            }
        });

        let bi_inner = Arc::clone(self);
        let bi_task = tokio::spawn(async move {
            let _ = bi_inner.bi_reader_loop(peer_id, conn).await;
        });

        let mut lc = self.lifecycle.lock().await;
        lc.tasks.retain(|t| !t.is_finished());
        lc.tasks.push(uni_task);
        lc.tasks.push(bi_task);
        Ok(())
    }

    async fn uni_reader_loop(
        &self,
        peer_id: PeerId,
        conn: Connection,
    ) -> Result<(), TransportError> {
        loop {
            let mut recv = conn
                .accept_uni()
                .await
                .map_err(|e| TransportError::Protocol(format!("accept_uni closed: {e}")))?;
            let mut header = [0u8; 5];
            recv.read_exact(&mut header)
                .await
                .map_err(|e| TransportError::Protocol(format!("uni header read failed: {e}")))?;
            let tag = header[0];
            if tag != TAG_CHAT_FRAME {
                return Err(TransportError::Protocol(format!(
                    "unexpected uni stream tag 0x{tag:02x}"
                )));
            }
            let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            if len == 0 || len > MAX_FRAME_BYTES {
                return Err(TransportError::TooLarge {
                    size: len,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut buf = vec![0u8; len];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| TransportError::Protocol(format!("uni frame read failed: {e}")))?;

            let generation = self.credits.acquire(len).await?;
            let _ = self.events_tx.send(PeerEvent::FrameReceived {
                from: peer_id,
                kind: TransportKind::Iroh,
                generation,
                frame: Bytes::from(buf),
            });
        }
    }

    async fn bi_reader_loop(
        self: &Arc<Self>,
        peer_id: PeerId,
        conn: Connection,
    ) -> Result<(), TransportError> {
        let rpc_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS_PER_PEER));
        loop {
            let (send, recv) = conn
                .accept_bi()
                .await
                .map_err(|e| TransportError::Protocol(format!("accept_bi closed: {e}")))?;
            let Ok(permit) = rpc_sem.clone().acquire_owned().await else {
                return Ok(());
            };
            let this = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(RPC_TIMEOUT, this.handle_bi_rpc(peer_id, send, recv))
                    .await;
            });
        }
    }

    async fn handle_bi_rpc(
        &self,
        peer_id: PeerId,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), TransportError> {
        let mut header = [0u8; 5];
        recv.read_exact(&mut header)
            .await
            .map_err(|e| TransportError::Protocol(format!("bi header read failed: {e}")))?;
        let tag = header[0];
        let req_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if req_len > MAX_FRAME_BYTES {
            return send_rpc_err(&mut send, "request exceeds maximum size").await;
        }
        let mut req_buf = vec![0u8; req_len];
        recv.read_exact(&mut req_buf)
            .await
            .map_err(|e| TransportError::Protocol(format!("bi body read failed: {e}")))?;

        match tag {
            TAG_BLOB_REQ => {
                let res = match decode_blob_range_req(&req_buf) {
                    Ok(req) => match &self.blob_responder {
                        Some(resp) => resp.serve_range(peer_id, req).await.map(|b| b.to_vec()),
                        None => Err(TransportError::Protocol(
                            "peer has no blob range responder".to_string(),
                        )),
                    },
                    Err(e) => Err(e),
                };
                match res {
                    Ok(bytes) if bytes.len() <= MAX_RANGE_RESPONSE_BYTES => {
                        send_rpc_ok(&mut send, &bytes).await
                    }
                    Ok(_) => send_rpc_err(&mut send, "blob range response too large").await,
                    Err(e) => send_rpc_err(&mut send, &e.to_string()).await,
                }
            }
            TAG_COMMIT_FETCH_REQ => {
                let res = match decode_commit_fetch_req(&req_buf) {
                    Ok(req) => match &self.commit_responder {
                        Some(resp) => match resp.serve_commits(peer_id, req).await {
                            Ok(commits) => encode_commit_fetch_resp(&commits),
                            Err(e) => Err(e),
                        },
                        None => Err(TransportError::Protocol(
                            "peer has no commit fetch responder".to_string(),
                        )),
                    },
                    Err(e) => Err(e),
                };
                match res {
                    Ok(bytes) if bytes.len() <= MAX_COMMIT_FETCH_RESPONSE_BYTES => {
                        send_rpc_ok(&mut send, &bytes).await
                    }
                    Ok(_) => send_rpc_err(&mut send, "commit fetch response too large").await,
                    Err(e) => send_rpc_err(&mut send, &e.to_string()).await,
                }
            }
            _ => send_rpc_err(&mut send, "unknown RPC tag").await,
        }
    }

    async fn bi_rpc(
        &self,
        peer: &PeerId,
        tag: u8,
        req_bytes: &[u8],
        max_resp_bytes: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let conn = {
            let sessions = self.sessions.read().await;
            sessions
                .get(peer)
                .map(|(_, c)| c.clone())
                .ok_or_else(|| TransportError::PeerNotFound(peer.to_hex()))?
        };
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Protocol(format!("open_bi failed: {e}")))?;

        let mut header = [0u8; 5];
        header[0] = tag;
        header[1..5].copy_from_slice(&(req_bytes.len() as u32).to_be_bytes());
        tokio::time::timeout(RPC_TIMEOUT, async {
            send.write_all(&header)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            send.write_all(req_bytes)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            send.finish()
                .map_err(|e| std::io::Error::other(e.to_string()))?;

            let mut status = [0u8; 1];
            recv.read_exact(&mut status)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if status[0] == 0x00 {
                let mut len_buf = [0u8; 4];
                recv.read_exact(&mut len_buf)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > max_resp_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("too_large:{len}"),
                    ));
                }
                let mut out = vec![0u8; len];
                recv.read_exact(&mut out)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                Ok(Ok(out))
            } else {
                let mut err_len_buf = [0u8; 2];
                recv.read_exact(&mut err_len_buf)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                let err_len = (u16::from_be_bytes(err_len_buf) as usize).min(MAX_PEER_ERROR_BYTES);
                let mut err_buf = vec![0u8; err_len];
                recv.read_exact(&mut err_buf)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                let msg = String::from_utf8_lossy(&err_buf).into_owned();
                Ok(Err(msg))
            }
        })
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| {
            let s = e.to_string();
            if let Some(rest) = s.strip_prefix("too_large:")
                && let Ok(size) = rest.parse::<usize>()
            {
                return TransportError::TooLarge {
                    size,
                    max: max_resp_bytes,
                };
            }
            TransportError::Io(e)
        })?
        .map_err(TransportError::Protocol)
    }
}

async fn write_all_stream(send: &mut SendStream, data: &[u8]) -> Result<(), TransportError> {
    send.write_all(data)
        .await
        .map_err(|e| TransportError::Protocol(format!("stream write failed: {e}")))
}

async fn send_rpc_ok(send: &mut SendStream, payload: &[u8]) -> Result<(), TransportError> {
    let mut hdr = BytesMut::with_capacity(5);
    hdr.put_u8(0x00);
    hdr.put_u32(payload.len() as u32);
    write_all_stream(send, &hdr).await?;
    write_all_stream(send, payload).await?;
    send.finish()
        .map_err(|e| TransportError::Protocol(format!("finish failed: {e}")))?;
    Ok(())
}

async fn send_rpc_err(send: &mut SendStream, msg: &str) -> Result<(), TransportError> {
    let truncated = truncate_utf8(msg, MAX_PEER_ERROR_BYTES);
    let bytes = truncated.as_bytes();
    let mut hdr = BytesMut::with_capacity(3);
    hdr.put_u8(0x01);
    hdr.put_u16(bytes.len() as u16);
    write_all_stream(send, &hdr).await?;
    write_all_stream(send, bytes).await?;
    send.finish()
        .map_err(|e| TransportError::Protocol(format!("finish failed: {e}")))?;
    Ok(())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn compute_iroh_transcript(
    role: u8,
    initiator_peer_id: &PeerId,
    responder_peer_id: &PeerId,
    initiator_ep_id: &EndpointId,
    responder_ep_id: &EndpointId,
    nonce_i: &[u8; 16],
    nonce_r: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mesh-chat-p2p/iroh-auth/v1");
    hasher.update(&[role]);
    hasher.update(&initiator_peer_id.0);
    hasher.update(&responder_peer_id.0);
    hasher.update(initiator_ep_id.as_bytes());
    hasher.update(responder_ep_id.as_bytes());
    hasher.update(nonce_i);
    hasher.update(nonce_r);
    *hasher.finalize().as_bytes()
}

async fn handshake_initiator(
    conn: &Connection,
    auth: &dyn FrameAuthenticator,
    local_ep_id: EndpointId,
    remote_ep_id: EndpointId,
    expected_peer_id: Option<PeerId>,
) -> Result<PeerId, TransportError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| TransportError::Protocol(format!("auth open_bi failed: {e}")))?;

    let local_id = auth.peer_id();
    let mut nonce_i = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_i);

    let mut hello = [0u8; 48];
    hello[0..32].copy_from_slice(&local_id.0);
    hello[32..48].copy_from_slice(&nonce_i);
    write_all_stream(&mut send, &hello).await?;

    let mut resp = [0u8; 112];
    recv.read_exact(&mut resp)
        .await
        .map_err(|e| TransportError::Protocol(format!("auth read resp failed: {e}")))?;
    let mut remote_pk = [0u8; 32];
    remote_pk.copy_from_slice(&resp[0..32]);
    let remote_id = PeerId(remote_pk);
    let mut nonce_r = [0u8; 16];
    nonce_r.copy_from_slice(&resp[32..48]);
    let mut sig_r = [0u8; 64];
    sig_r.copy_from_slice(&resp[48..112]);

    if let Some(expected) = expected_peer_id
        && expected != remote_id
    {
        return Err(TransportError::EndpointMismatch {
            expected: expected.to_hex(),
            actual: remote_id.to_hex(),
        });
    }
    auth.authorize_peer(&remote_id)?;

    let resp_transcript = compute_iroh_transcript(
        b'R',
        &local_id,
        &remote_id,
        &local_ep_id,
        &remote_ep_id,
        &nonce_i,
        &nonce_r,
    );
    auth.verify_peer_signature(&remote_id, &resp_transcript, &sig_r)?;

    let init_transcript = compute_iroh_transcript(
        b'I',
        &local_id,
        &remote_id,
        &local_ep_id,
        &remote_ep_id,
        &nonce_i,
        &nonce_r,
    );
    let sig_i = auth.sign_challenge(&init_transcript)?;
    write_all_stream(&mut send, &sig_i).await?;
    send.finish()
        .map_err(|e| TransportError::Protocol(format!("auth finish failed: {e}")))?;

    Ok(remote_id)
}

async fn handshake_responder(
    conn: &Connection,
    auth: &dyn FrameAuthenticator,
    local_ep_id: EndpointId,
    remote_ep_id: EndpointId,
) -> Result<PeerId, TransportError> {
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| TransportError::Protocol(format!("auth accept_bi failed: {e}")))?;

    let mut hello = [0u8; 48];
    recv.read_exact(&mut hello)
        .await
        .map_err(|e| TransportError::Protocol(format!("auth read hello failed: {e}")))?;
    let mut remote_pk = [0u8; 32];
    remote_pk.copy_from_slice(&hello[0..32]);
    let remote_id = PeerId(remote_pk);
    let mut nonce_i = [0u8; 16];
    nonce_i.copy_from_slice(&hello[32..48]);

    auth.authorize_peer(&remote_id)?;

    let local_id = auth.peer_id();
    let mut nonce_r = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_r);

    let resp_transcript = compute_iroh_transcript(
        b'R',
        &remote_id,
        &local_id,
        &remote_ep_id,
        &local_ep_id,
        &nonce_i,
        &nonce_r,
    );
    let sig_r = auth.sign_challenge(&resp_transcript)?;

    let mut resp = [0u8; 112];
    resp[0..32].copy_from_slice(&local_id.0);
    resp[32..48].copy_from_slice(&nonce_r);
    resp[48..112].copy_from_slice(&sig_r);
    write_all_stream(&mut send, &resp).await?;
    send.finish()
        .map_err(|e| TransportError::Protocol(format!("auth finish failed: {e}")))?;

    let mut sig_i = [0u8; 64];
    recv.read_exact(&mut sig_i)
        .await
        .map_err(|e| TransportError::Protocol(format!("auth read sig_i failed: {e}")))?;
    let init_transcript = compute_iroh_transcript(
        b'I',
        &remote_id,
        &local_id,
        &remote_ep_id,
        &local_ep_id,
        &nonce_i,
        &nonce_r,
    );
    auth.verify_peer_signature(&remote_id, &init_transcript, &sig_i)?;

    Ok(remote_id)
}
