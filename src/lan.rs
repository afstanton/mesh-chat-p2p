use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast, oneshot};
use tokio::task::JoinHandle;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

use crate::credits::CreditGate;
use crate::error::TransportError;
use crate::limits::{
    MAX_COMMIT_FETCH_RESPONSE_BYTES, MAX_CONCURRENT_SESSIONS, MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES,
    MAX_PEER_ERROR_BYTES, MAX_PENDING_HANDSHAKES, MAX_RANGE_CHUNKS, MAX_RANGE_RESPONSE_BYTES,
};
use crate::transport::MeshTransport;
use crate::types::{
    BlobRangeRequest, BlobRangeResponder, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, FrameAuthenticator, PeerEndpointInfo, PeerEvent, PeerId, TransportKind,
};
use crate::wire::{
    decode_commit_fetch_req, decode_commit_fetch_resp, encode_commit_fetch_req,
    encode_commit_fetch_resp,
};

const TAG_CHAT_FRAME: u8 = 0x01;
const TAG_BLOB_REQ: u8 = 0x02;
const TAG_BLOB_RESP: u8 = 0x03;
const TAG_COMMIT_FETCH_REQ: u8 = 0x04;
const TAG_COMMIT_FETCH_RESP: u8 = 0x05;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RPC_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

type PendingRpcMap =
    Arc<Mutex<HashMap<(PeerId, u64), oneshot::Sender<Result<Bytes, TransportError>>>>>;

struct CipherState {
    cipher: ChaCha20Poly1305,
    nonce_seq: u64,
}

impl CipherState {
    fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new_from_slice(&key)
                .expect("32-byte ChaCha20Poly1305 key is always valid"),
            nonce_seq: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], TransportError> {
        let seq = self.nonce_seq;
        self.nonce_seq = self
            .nonce_seq
            .checked_add(1)
            .ok_or_else(|| TransportError::Protocol("cipher nonce overflow".to_string()))?;
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());
        Ok(nonce)
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| TransportError::Protocol("AEAD encryption failed".to_string()))
    }

    fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let nonce_bytes = self.next_nonce()?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| TransportError::AuthFailed("AEAD decryption failed".to_string()))
    }
}

struct PeerSession {
    writer: Mutex<(OwnedWriteHalf, CipherState)>,
}

#[derive(Default)]
struct Lifecycle {
    started: bool,
    tasks: Vec<JoinHandle<()>>,
    #[cfg(feature = "mdns")]
    mdns_daemon: Option<mdns_sd::ServiceDaemon>,
}

struct LanInner {
    auth: Arc<dyn FrameAuthenticator>,
    credits: Arc<CreditGate>,
    responder: Option<Arc<dyn BlobRangeResponder>>,
    commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    bind_addr: SocketAddr,
    listen_addr: RwLock<Option<SocketAddr>>,
    events_tx: broadcast::Sender<PeerEvent>,
    sessions: RwLock<HashMap<PeerId, Arc<PeerSession>>>,
    pending_rpcs: PendingRpcMap,
    next_req_id: AtomicU64,
    handshake_sem: Arc<Semaphore>,
    lifecycle: Mutex<Lifecycle>,
}

/// Stage 1 LAN transport over mutually authenticated, ChaCha20Poly1305-encrypted
/// TCP streams with optional mDNS (`_meshchat._tcp.local.`) discovery.
///
/// Dropping [`LanTransport`] (or calling [`LanTransport::shutdown`]) stops the
/// listener, active session tasks, and mDNS daemon.
pub struct LanTransport {
    inner: Arc<LanInner>,
}

impl Drop for LanTransport {
    fn drop(&mut self) {
        if let Ok(mut lc) = self.inner.lifecycle.try_lock() {
            for handle in lc.tasks.drain(..) {
                handle.abort();
            }
            #[cfg(feature = "mdns")]
            if let Some(daemon) = lc.mdns_daemon.take() {
                let _ = daemon.shutdown();
            }
            lc.started = false;
        }
    }
}

impl LanTransport {
    /// Create a new [`LanTransport`] bound to `bind_addr` (use `0.0.0.0:0` or
    /// `127.0.0.1:0` for an OS-assigned ephemeral port).
    pub fn new(
        auth: Arc<dyn FrameAuthenticator>,
        credits: Arc<CreditGate>,
        responder: Option<Arc<dyn BlobRangeResponder>>,
        bind_addr: SocketAddr,
    ) -> Self {
        Self::new_with_responders(auth, credits, responder, None, bind_addr)
    }

    /// Create a new [`LanTransport`] with optional blob and commit-fetch responders.
    pub fn new_with_responders(
        auth: Arc<dyn FrameAuthenticator>,
        credits: Arc<CreditGate>,
        responder: Option<Arc<dyn BlobRangeResponder>>,
        commit_responder: Option<Arc<dyn CommitFetchResponder>>,
        bind_addr: SocketAddr,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(LanInner {
                auth,
                credits,
                responder,
                commit_responder,
                bind_addr,
                listen_addr: RwLock::new(None),
                events_tx,
                sessions: RwLock::new(HashMap::new()),
                pending_rpcs: Arc::new(Mutex::new(HashMap::new())),
                next_req_id: AtomicU64::new(1),
                handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
                lifecycle: Mutex::new(Lifecycle::default()),
            }),
        }
    }

    /// Returns the actual bound listening address after [`MeshTransport::start`].
    pub async fn local_addr(&self) -> Option<SocketAddr> {
        *self.inner.listen_addr.read().await
    }

    /// Connect to a remote LAN peer at `addr`.
    ///
    /// When `expected_peer_id` is `Some`, the handshake rejects any endpoint
    /// that does not prove possession of that exact `device_pk` with
    /// [`TransportError::EndpointMismatch`].
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected_peer_id: Option<PeerId>,
    ) -> Result<PeerId, TransportError> {
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let (peer_id, reader, rx_cipher, writer, tx_cipher) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_initiator(stream, self.inner.auth.as_ref(), expected_peer_id),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;

        self.inner
            .register_session(peer_id, reader, rx_cipher, writer, tx_cipher)
            .await?;
        Ok(peer_id)
    }

    /// Gracefully stop the listener, active sessions, and discovery tasks.
    pub async fn shutdown(&self) {
        let mut lc = self.inner.lifecycle.lock().await;
        for handle in lc.tasks.drain(..) {
            handle.abort();
        }
        #[cfg(feature = "mdns")]
        if let Some(daemon) = lc.mdns_daemon.take() {
            let _ = daemon.shutdown();
        }
        lc.started = false;
        drop(lc);

        *self.inner.listen_addr.write().await = None;
        self.inner.sessions.write().await.clear();
        let mut rpcs = self.inner.pending_rpcs.lock().await;
        for (_, tx) in rpcs.drain() {
            let _ = tx.send(Err(TransportError::Closed));
        }
    }
}

impl LanInner {
    async fn register_session(
        self: &Arc<Self>,
        peer_id: PeerId,
        reader: OwnedReadHalf,
        rx_cipher: CipherState,
        writer: OwnedWriteHalf,
        tx_cipher: CipherState,
    ) -> Result<(), TransportError> {
        let session = Arc::new(PeerSession {
            writer: Mutex::new((writer, tx_cipher)),
        });
        {
            let mut guard = self.sessions.write().await;
            if !guard.contains_key(&peer_id) && guard.len() >= MAX_CONCURRENT_SESSIONS {
                return Err(TransportError::Backpressure);
            }
            guard.insert(peer_id, Arc::clone(&session));
        }
        let _ = self.events_tx.send(PeerEvent::Connected {
            peer_id,
            kind: TransportKind::Lan,
        });

        let this = Arc::clone(self);
        let session_ref = Arc::clone(&session);
        let handle = tokio::spawn(async move {
            let reason = match this.read_loop(peer_id, reader, rx_cipher).await {
                Ok(()) => "closed".to_string(),
                Err(e) => e.to_string(),
            };
            let removed_active = {
                let mut guard = this.sessions.write().await;
                if guard
                    .get(&peer_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &session_ref))
                {
                    guard.remove(&peer_id);
                    true
                } else {
                    false
                }
            };
            if removed_active {
                this.fail_pending_rpcs(&peer_id, TransportError::Closed)
                    .await;
                let _ = this.events_tx.send(PeerEvent::Disconnected {
                    peer_id,
                    kind: TransportKind::Lan,
                    reason,
                });
            }
        });
        self.lifecycle.lock().await.tasks.push(handle);
        Ok(())
    }

    async fn fail_pending_rpcs(&self, peer_id: &PeerId, err_template: TransportError) {
        let mut rpcs = self.pending_rpcs.lock().await;
        let keys: Vec<(PeerId, u64)> = rpcs
            .keys()
            .filter(|(pid, _)| pid == peer_id)
            .copied()
            .collect();
        let msg = err_template.to_string();
        for key in keys {
            if let Some(tx) = rpcs.remove(&key) {
                let _ = tx.send(Err(TransportError::Protocol(msg.clone())));
            }
        }
    }

    async fn read_loop(
        self: &Arc<Self>,
        peer_id: PeerId,
        mut reader: OwnedReadHalf,
        mut rx_cipher: CipherState,
    ) -> Result<(), TransportError> {
        loop {
            let max_ct_bytes = MAX_RANGE_RESPONSE_BYTES.max(MAX_COMMIT_FETCH_RESPONSE_BYTES) + 64;
            let ct = match read_len_prefixed(&mut reader, max_ct_bytes).await {
                Ok(buf) => buf,
                Err(TransportError::Closed) => return Ok(()),
                Err(e) => return Err(e),
            };
            let pt = rx_cipher.open(&ct)?;
            if pt.is_empty() {
                return Err(TransportError::Protocol("empty LAN message".to_string()));
            }
            match pt[0] {
                TAG_CHAT_FRAME => {
                    let payload = Bytes::copy_from_slice(&pt[1..]);
                    if payload.len() > MAX_FRAME_BYTES {
                        return Err(TransportError::TooLarge {
                            size: payload.len(),
                            max: MAX_FRAME_BYTES,
                        });
                    }
                    let frame_len = payload.len();
                    let generation = self.credits.acquire(frame_len).await?;
                    if self
                        .events_tx
                        .send(PeerEvent::FrameReceived {
                            from: peer_id,
                            kind: TransportKind::Lan,
                            generation,
                            frame: payload,
                        })
                        .is_err()
                    {
                        // No active subscriber to drain the frame; refund credit.
                        self.credits.grant_credits(generation, 1, frame_len);
                    }
                }
                TAG_BLOB_REQ => {
                    let this = Arc::clone(self);
                    let body = pt[1..].to_vec();
                    tokio::spawn(async move {
                        let _ = this.handle_blob_req(peer_id, &body).await;
                    });
                }
                TAG_BLOB_RESP => {
                    self.handle_rpc_resp(peer_id, &pt[1..], MAX_RANGE_RESPONSE_BYTES)
                        .await?;
                }
                TAG_COMMIT_FETCH_REQ => {
                    let this = Arc::clone(self);
                    let body = pt[1..].to_vec();
                    tokio::spawn(async move {
                        let _ = this.handle_commit_fetch_req(peer_id, &body).await;
                    });
                }
                TAG_COMMIT_FETCH_RESP => {
                    self.handle_rpc_resp(peer_id, &pt[1..], MAX_COMMIT_FETCH_RESPONSE_BYTES)
                        .await?;
                }
                other => {
                    return Err(TransportError::Protocol(format!(
                        "unknown LAN frame tag 0x{other:02x}"
                    )));
                }
            }
        }
    }

    async fn handle_blob_req(&self, peer_id: PeerId, body: &[u8]) -> Result<(), TransportError> {
        if body.len() != 8 + 32 + 8 + 8 {
            return Err(TransportError::Protocol(
                "malformed blob request".to_string(),
            ));
        }
        let req_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let mut blob_hash = [0u8; 32];
        blob_hash.copy_from_slice(&body[8..40]);
        let start_chunk = u64::from_le_bytes(body[40..48].try_into().unwrap());
        let chunk_count = u64::from_le_bytes(body[48..56].try_into().unwrap());

        let result = if chunk_count == 0 || chunk_count > MAX_RANGE_CHUNKS {
            Err(TransportError::InvalidArgument(
                "invalid chunk_count".to_string(),
            ))
        } else if let Some(ref responder) = self.responder {
            responder
                .serve_range(
                    peer_id,
                    BlobRangeRequest {
                        blob_hash,
                        start_chunk,
                        chunk_count,
                    },
                )
                .await
        } else {
            Err(TransportError::Protocol(
                "peer has no blob range responder".to_string(),
            ))
        };

        let mut resp = BytesMut::with_capacity(1 + 8 + 1 + 64);
        resp.put_u8(TAG_BLOB_RESP);
        resp.put_u64_le(req_id);
        match result {
            Ok(bytes) if bytes.len() <= MAX_RANGE_RESPONSE_BYTES => {
                resp.put_u8(1);
                resp.extend_from_slice(&bytes);
            }
            Ok(_bytes) => {
                resp.put_u8(0);
                resp.extend_from_slice(
                    format!("range response exceeds {MAX_RANGE_RESPONSE_BYTES} bytes").as_bytes(),
                );
            }
            Err(e) => {
                resp.put_u8(0);
                let err_str = e.to_string();
                let msg = truncate_utf8(&err_str, MAX_PEER_ERROR_BYTES);
                resp.extend_from_slice(msg.as_bytes());
            }
        }
        self.send_encrypted(&peer_id, &resp).await
    }

    async fn handle_commit_fetch_req(
        &self,
        peer_id: PeerId,
        body: &[u8],
    ) -> Result<(), TransportError> {
        if body.len() < 8 {
            return Err(TransportError::Protocol(
                "malformed commit fetch request".to_string(),
            ));
        }
        let req_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let result = match decode_commit_fetch_req(&body[8..]) {
            Ok(req) => {
                if let Some(ref responder) = self.commit_responder {
                    match responder.serve_commits(peer_id, req).await {
                        Ok(resp) => encode_commit_fetch_resp(&resp),
                        Err(e) => Err(e),
                    }
                } else {
                    Err(TransportError::Protocol(
                        "peer has no commit fetch responder".to_string(),
                    ))
                }
            }
            Err(e) => Err(e),
        };

        let mut resp = BytesMut::with_capacity(1 + 8 + 1 + 64);
        resp.put_u8(TAG_COMMIT_FETCH_RESP);
        resp.put_u64_le(req_id);
        match result {
            Ok(bytes) if bytes.len() <= MAX_COMMIT_FETCH_RESPONSE_BYTES => {
                resp.put_u8(1);
                resp.extend_from_slice(&bytes);
            }
            Ok(_) => {
                resp.put_u8(0);
                resp.extend_from_slice(
                    format!(
                        "commit fetch response exceeds {MAX_COMMIT_FETCH_RESPONSE_BYTES} bytes"
                    )
                    .as_bytes(),
                );
            }
            Err(e) => {
                resp.put_u8(0);
                let err_str = e.to_string();
                let msg = truncate_utf8(&err_str, MAX_PEER_ERROR_BYTES);
                resp.extend_from_slice(msg.as_bytes());
            }
        }
        self.send_encrypted(&peer_id, &resp).await
    }

    async fn handle_rpc_resp(
        &self,
        peer_id: PeerId,
        body: &[u8],
        max_bytes: usize,
    ) -> Result<(), TransportError> {
        if body.len() < 9 {
            return Err(TransportError::Protocol(
                "malformed RPC response".to_string(),
            ));
        }
        let req_id = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let ok = body[8];
        let payload = &body[9..];
        let res = if ok == 1 {
            if payload.len() > max_bytes {
                Err(TransportError::TooLarge {
                    size: payload.len(),
                    max: max_bytes,
                })
            } else {
                Ok(Bytes::copy_from_slice(payload))
            }
        } else {
            let msg = String::from_utf8_lossy(payload).into_owned();
            Err(TransportError::Protocol(msg))
        };
        if let Some(tx) = self.pending_rpcs.lock().await.remove(&(peer_id, req_id)) {
            let _ = tx.send(res);
        }
        Ok(())
    }

    async fn send_encrypted(
        &self,
        peer_id: &PeerId,
        plaintext: &[u8],
    ) -> Result<(), TransportError> {
        let session = {
            let guard = self.sessions.read().await;
            guard
                .get(peer_id)
                .cloned()
                .ok_or_else(|| TransportError::PeerNotFound(peer_id.to_hex()))?
        };
        let mut writer_guard = session.writer.lock().await;
        let (writer, cipher) = &mut *writer_guard;
        let ct = cipher.seal(plaintext)?;
        tokio::time::timeout(WRITE_TIMEOUT, write_len_prefixed(writer, &ct))
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

#[async_trait]
impl MeshTransport for LanTransport {
    async fn start(&self, local_id: PeerEndpointInfo) -> Result<(), TransportError> {
        if local_id.peer_id != self.inner.auth.peer_id() {
            return Err(TransportError::InvalidArgument(
                "PeerEndpointInfo.peer_id does not match authenticator peer_id".to_string(),
            ));
        }

        let mut lc = self.inner.lifecycle.lock().await;
        if lc.started {
            return Err(TransportError::InvalidArgument(
                "LanTransport is already started".to_string(),
            ));
        }

        let listener = TcpListener::bind(self.inner.bind_addr).await?;
        let bound_addr = listener.local_addr()?;
        *self.inner.listen_addr.write().await = Some(bound_addr);

        #[cfg(feature = "mdns")]
        {
            let (daemon, mdns_task) = start_mdns_discovery(
                local_id.peer_id,
                bound_addr.port(),
                self.inner.events_tx.clone(),
            )?;
            lc.mdns_daemon = Some(daemon);
            lc.tasks.push(mdns_task);
        }

        let inner = Arc::clone(&self.inner);
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = inner.handshake_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let srv = Arc::clone(&inner);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok((peer_id, reader, rx_cipher, writer, tx_cipher))) =
                        tokio::time::timeout(
                            HANDSHAKE_TIMEOUT,
                            handshake_responder(stream, srv.auth.as_ref()),
                        )
                        .await
                    {
                        let _ = srv
                            .register_session(peer_id, reader, rx_cipher, writer, tx_cipher)
                            .await;
                    }
                });
            }
        });
        lc.tasks.push(accept_task);
        lc.started = true;
        Ok(())
    }

    fn peer_events(&self) -> broadcast::Receiver<PeerEvent> {
        self.inner.events_tx.subscribe()
    }

    async fn send_frame(&self, peer: &PeerId, frame: Bytes) -> Result<(), TransportError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: frame.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let mut pt = Vec::with_capacity(1 + frame.len());
        pt.push(TAG_CHAT_FRAME);
        pt.extend_from_slice(&frame);
        self.inner.send_encrypted(peer, &pt).await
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
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_rpcs
            .lock()
            .await
            .insert((*peer, req_id), tx);

        let mut pt = BytesMut::with_capacity(1 + 8 + 32 + 8 + 8);
        pt.put_u8(TAG_BLOB_REQ);
        pt.put_u64_le(req_id);
        pt.extend_from_slice(&req.blob_hash);
        pt.put_u64_le(req.start_chunk);
        pt.put_u64_le(req.chunk_count);

        if let Err(e) = self.inner.send_encrypted(peer, &pt).await {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
            return Err(e);
        }

        match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(TransportError::Closed),
            Err(_) => {
                self.inner
                    .pending_rpcs
                    .lock()
                    .await
                    .remove(&(*peer, req_id));
                Err(TransportError::Timeout)
            }
        }
    }

    async fn fetch_commits(
        &self,
        peer: &PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let encoded_req = encode_commit_fetch_req(&req)?;
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_rpcs
            .lock()
            .await
            .insert((*peer, req_id), tx);

        let mut pt = BytesMut::with_capacity(1 + 8 + encoded_req.len());
        pt.put_u8(TAG_COMMIT_FETCH_REQ);
        pt.put_u64_le(req_id);
        pt.extend_from_slice(&encoded_req);

        if let Err(e) = self.inner.send_encrypted(peer, &pt).await {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
            return Err(e);
        }

        let raw = match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(res)) => res?,
            Ok(Err(_)) => return Err(TransportError::Closed),
            Err(_) => {
                self.inner
                    .pending_rpcs
                    .lock()
                    .await
                    .remove(&(*peer, req_id));
                return Err(TransportError::Timeout);
            }
        };
        let resp = decode_commit_fetch_resp(&raw)?;
        crate::wire::validate_commit_fetch_resp(&resp, req.from_epoch)?;
        Ok(resp)
    }
}

async fn handshake_initiator(
    stream: TcpStream,
    auth: &dyn FrameAuthenticator,
    expected_peer_id: Option<PeerId>,
) -> Result<
    (
        PeerId,
        OwnedReadHalf,
        CipherState,
        OwnedWriteHalf,
        CipherState,
    ),
    TransportError,
> {
    let (mut reader, mut writer) = stream.into_split();
    let local_id = auth.peer_id();
    let eph_sk = EphemeralSecret::random_from_rng(rand::thread_rng());
    let eph_pk = PublicKey::from(&eph_sk);
    let mut nonce_i = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_i);

    let mut hello = Vec::with_capacity(80);
    hello.extend_from_slice(&local_id.0);
    hello.extend_from_slice(eph_pk.as_bytes());
    hello.extend_from_slice(&nonce_i);
    write_len_prefixed(&mut writer, &hello).await?;

    let ack = read_len_prefixed(&mut reader, MAX_HANDSHAKE_BYTES).await?;
    if ack.len() != 32 + 32 + 16 + 64 {
        return Err(TransportError::Protocol(
            "invalid HelloAck length".to_string(),
        ));
    }
    let peer_r = PeerId(ack[0..32].try_into().unwrap());
    if peer_r == local_id {
        return Err(TransportError::InvalidArgument(
            "cannot connect to self".to_string(),
        ));
    }
    if let Some(expected) = expected_peer_id
        && peer_r != expected
    {
        return Err(TransportError::EndpointMismatch {
            expected: expected.to_hex(),
            actual: peer_r.to_hex(),
        });
    }
    auth.authorize_peer(&peer_r)?;

    let eph_r_bytes: [u8; 32] = ack[32..64].try_into().unwrap();
    let nonce_r: [u8; 16] = ack[64..80].try_into().unwrap();
    let sig_r: [u8; 64] = ack[80..144].try_into().unwrap();

    let transcript = build_transcript(
        &local_id,
        eph_pk.as_bytes(),
        &nonce_i,
        &peer_r,
        &eph_r_bytes,
        &nonce_r,
    );
    auth.verify_peer_signature(&peer_r, &transcript, &sig_r)?;

    let sig_i = auth.sign_challenge(&transcript)?;
    write_len_prefixed(&mut writer, &sig_i).await?;

    let shared_secret = eph_sk.diffie_hellman(&PublicKey::from(eph_r_bytes));
    if !shared_secret.was_contributory() {
        return Err(TransportError::AuthFailed(
            "non-contributory X25519 ephemeral key".to_string(),
        ));
    }
    let mut shared = shared_secret.to_bytes();
    let (tx_key, rx_key) = derive_directional_keys(&shared, &transcript, true);
    shared.zeroize();

    Ok((
        peer_r,
        reader,
        CipherState::new(rx_key),
        writer,
        CipherState::new(tx_key),
    ))
}

async fn handshake_responder(
    stream: TcpStream,
    auth: &dyn FrameAuthenticator,
) -> Result<
    (
        PeerId,
        OwnedReadHalf,
        CipherState,
        OwnedWriteHalf,
        CipherState,
    ),
    TransportError,
> {
    let (mut reader, mut writer) = stream.into_split();
    let hello = read_len_prefixed(&mut reader, MAX_HANDSHAKE_BYTES).await?;
    if hello.len() != 32 + 32 + 16 {
        return Err(TransportError::Protocol("invalid Hello length".to_string()));
    }
    let peer_i = PeerId(hello[0..32].try_into().unwrap());
    let local_id = auth.peer_id();
    if peer_i == local_id {
        return Err(TransportError::InvalidArgument(
            "cannot accept connection from self".to_string(),
        ));
    }
    auth.authorize_peer(&peer_i)?;

    let eph_i_bytes: [u8; 32] = hello[32..64].try_into().unwrap();
    let nonce_i: [u8; 16] = hello[64..80].try_into().unwrap();

    let eph_sk = EphemeralSecret::random_from_rng(rand::thread_rng());
    let eph_pk = PublicKey::from(&eph_sk);
    let mut nonce_r = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_r);

    let transcript = build_transcript(
        &peer_i,
        &eph_i_bytes,
        &nonce_i,
        &local_id,
        eph_pk.as_bytes(),
        &nonce_r,
    );
    let sig_r = auth.sign_challenge(&transcript)?;

    let mut ack = Vec::with_capacity(144);
    ack.extend_from_slice(&local_id.0);
    ack.extend_from_slice(eph_pk.as_bytes());
    ack.extend_from_slice(&nonce_r);
    ack.extend_from_slice(&sig_r);
    write_len_prefixed(&mut writer, &ack).await?;

    let client_auth = read_len_prefixed(&mut reader, MAX_HANDSHAKE_BYTES).await?;
    if client_auth.len() != 64 {
        return Err(TransportError::Protocol(
            "invalid ClientAuth length".to_string(),
        ));
    }
    let sig_i: [u8; 64] = client_auth.try_into().unwrap();
    auth.verify_peer_signature(&peer_i, &transcript, &sig_i)?;

    let shared_secret = eph_sk.diffie_hellman(&PublicKey::from(eph_i_bytes));
    if !shared_secret.was_contributory() {
        return Err(TransportError::AuthFailed(
            "non-contributory X25519 ephemeral key".to_string(),
        ));
    }
    let mut shared = shared_secret.to_bytes();
    let (tx_key, rx_key) = derive_directional_keys(&shared, &transcript, false);
    shared.zeroize();

    Ok((
        peer_i,
        reader,
        CipherState::new(rx_key),
        writer,
        CipherState::new(tx_key),
    ))
}

fn build_transcript(
    peer_i: &PeerId,
    eph_i: &[u8; 32],
    nonce_i: &[u8; 16],
    peer_r: &PeerId,
    eph_r: &[u8; 32],
    nonce_r: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mesh/chat/p2p-lan-hs/v1");
    hasher.update(&peer_i.0);
    hasher.update(eph_i);
    hasher.update(nonce_i);
    hasher.update(&peer_r.0);
    hasher.update(eph_r);
    hasher.update(nonce_r);
    *hasher.finalize().as_bytes()
}

fn derive_directional_keys(
    shared: &[u8; 32],
    transcript: &[u8; 32],
    is_initiator: bool,
) -> ([u8; 32], [u8; 32]) {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(shared);
    material[32..].copy_from_slice(transcript);
    let i_to_r = blake3::derive_key("mesh/chat/p2p-lan/i2r/v1", &material);
    let r_to_i = blake3::derive_key("mesh/chat/p2p-lan/r2i/v1", &material);
    material.zeroize();
    if is_initiator {
        (i_to_r, r_to_i)
    } else {
        (r_to_i, i_to_r)
    }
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

async fn write_len_prefixed(
    writer: &mut OwnedWriteHalf,
    data: &[u8],
) -> Result<(), TransportError> {
    let len = u32::try_from(data.len())
        .map_err(|_| TransportError::InvalidArgument("frame length exceeds u32".to_string()))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_len_prefixed(
    reader: &mut OwnedReadHalf,
    max_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(TransportError::Closed);
        }
        Err(e) => return Err(TransportError::Io(e)),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_len {
        return Err(TransportError::TooLarge {
            size: len,
            max: max_len,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(feature = "mdns")]
fn start_mdns_discovery(
    local_peer_id: PeerId,
    port: u16,
    events_tx: broadcast::Sender<PeerEvent>,
) -> Result<(mdns_sd::ServiceDaemon, JoinHandle<()>), TransportError> {
    use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

    let daemon = ServiceDaemon::new()
        .map_err(|e| TransportError::Protocol(format!("mDNS daemon failed: {e}")))?;
    let short = local_peer_id.short_hex();
    let host = format!("{short}.local.");
    let peer_hex = local_peer_id.to_hex();
    let props = [("peer_id", peer_hex.as_str())];
    let info = ServiceInfo::new(
        crate::limits::MDNS_SERVICE_TYPE,
        &short,
        &host,
        "",
        port,
        &props[..],
    )
    .map_err(|e| TransportError::Protocol(format!("mDNS ServiceInfo failed: {e}")))?;
    daemon
        .register(info.enable_addr_auto())
        .map_err(|e| TransportError::Protocol(format!("mDNS register failed: {e}")))?;
    let receiver = daemon
        .browse(crate::limits::MDNS_SERVICE_TYPE)
        .map_err(|e| TransportError::Protocol(format!("mDNS browse failed: {e}")))?;

    let handle = tokio::spawn(async move {
        while let Ok(event) = receiver.recv_async().await {
            if let ServiceEvent::ServiceResolved(resolved) = event
                && let Some(hex_id) = resolved.get_property_val_str("peer_id")
                && let Some(peer_id) = decode_peer_hex(hex_id)
                && peer_id != local_peer_id
            {
                let addrs = resolved
                    .get_addresses()
                    .iter()
                    .map(|ip| SocketAddr::new(ip.to_ip_addr(), resolved.get_port()))
                    .collect();
                let _ = events_tx.send(PeerEvent::Discovered {
                    peer_id,
                    kind: TransportKind::Lan,
                    addrs,
                });
            }
        }
    });
    Ok((daemon, handle))
}

/// Decode a 64-character ASCII hex `PeerId` string without panicking on
/// non-ASCII UTF-8 input.
#[cfg(any(feature = "mdns", test))]
pub(crate) fn decode_peer_hex(hex: &str) -> Option<PeerId> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte_str = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(byte_str, 16).ok()?;
    }
    Some(PeerId(out))
}

#[cfg(test)]
mod tests {
    use super::decode_peer_hex;

    #[test]
    fn decode_peer_hex_rejects_non_ascii_without_panicking() {
        let mut malformed = String::from("€");
        malformed.push_str(&"0".repeat(61));
        assert_eq!(malformed.len(), 64);
        assert!(decode_peer_hex(&malformed).is_none());
    }
}
