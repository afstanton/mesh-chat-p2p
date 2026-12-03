use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use arti_client::config::TorClientConfigBuilder;
use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use futures::StreamExt;
use safelog::DisplayRedacted as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, RwLock, Semaphore, broadcast, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tor_cell::relaycell::msg::{Connected, End};
use tor_hsservice::{HsNickname, RunningOnionService, handle_rend_requests};
use tor_proto::stream::IncomingStreamRequest;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

use crate::credits::CreditGate;
use crate::error::TransportError;
use crate::limits::{
    MAX_COMMIT_FETCH_RESPONSE_BYTES, MAX_CONCURRENT_RPCS_PER_PEER, MAX_CONCURRENT_SESSIONS,
    MAX_FRAME_BYTES, MAX_HANDSHAKE_BYTES, MAX_PEER_ERROR_BYTES, MAX_PENDING_HANDSHAKES,
    MAX_RANGE_RESPONSE_BYTES,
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
const TAG_BLOB_RESP: u8 = 0x03;
const TAG_COMMIT_FETCH_REQ: u8 = 0x04;
const TAG_COMMIT_FETCH_RESP: u8 = 0x05;
const HANDSHAKE_DOMAIN: &[u8] = b"mesh-chat-p2p-tor-v1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_QUEUED_CHAT_FRAMES_PER_PEER: usize = 64;
const MAX_QUEUED_CHAT_BYTES_PER_PEER: usize = 4 * 1024 * 1024;

/// Default virtual port used by the Mesh Chat v3 onion service.
pub const DEFAULT_TOR_ONION_PORT: u16 = 9471;

type BoxedWriter = Box<dyn AsyncWrite + Unpin + Send>;
type PendingRpcMap =
    Arc<Mutex<HashMap<(PeerId, u64), oneshot::Sender<Result<Bytes, TransportError>>>>>;

/// Parse and strictly validate a `<56-char-v3-base32>.onion:<port>` address.
///
/// Rejects clearnet hostnames, IPv4/IPv6 literals, v2 `.onion` addresses,
/// uppercase or non-base32 characters, schemes, paths, and port `0` so Tor
/// mode never leaks clearnet traffic.
pub fn parse_onion_addr(addr: &str) -> Result<(String, u16), TransportError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.contains("://") || trimmed.contains('/') {
        return Err(TransportError::InvalidArgument(
            "onion address must be <56-char-v3>.onion:<port> without scheme or path".to_string(),
        ));
    }
    let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
        TransportError::InvalidArgument("onion address must include :<port>".to_string())
    })?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| TransportError::InvalidArgument("invalid onion port".to_string()))?;
    if port == 0 {
        return Err(TransportError::InvalidArgument(
            "onion port cannot be 0".to_string(),
        ));
    }
    let label = host.strip_suffix(".onion").ok_or_else(|| {
        TransportError::InvalidArgument("Tor transport only accepts .onion addresses".to_string())
    })?;
    if label.len() != 56 || !label.bytes().all(is_rfc4648_base32_lower) {
        return Err(TransportError::InvalidArgument(
            "onion address must be a valid 56-char lowercase v3 .onion".to_string(),
        ));
    }
    Ok((host.to_string(), port))
}

fn is_rfc4648_base32_lower(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'2'..=b'7')
}

/// Configuration for [`TorTransport`] backed by `arti`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorConfig {
    /// Persistent Arti state directory (stores onion service keys & guards).
    pub state_dir: PathBuf,
    /// Arti directory cache directory.
    pub cache_dir: PathBuf,
    /// Virtual port exposed on the v3 onion service (default [`DEFAULT_TOR_ONION_PORT`]).
    pub onion_port: u16,
    /// Onion service nickname used in Arti's keystore (default `"mesh-chat"`).
    pub hs_nickname: String,
    /// Timeout for dialing a peer's `.onion` service over Tor (default 60s).
    pub connect_timeout: Duration,
}

impl TorConfig {
    /// Construct a [`TorConfig`] with default port, nickname, and timeout.
    pub fn new(state_dir: impl Into<PathBuf>, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            cache_dir: cache_dir.into(),
            onion_port: DEFAULT_TOR_ONION_PORT,
            hs_nickname: "mesh-chat".to_string(),
            connect_timeout: Duration::from_secs(60),
        }
    }

    /// Validate directory paths, port, and onion service nickname.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.state_dir.as_os_str().is_empty() {
            return Err(TransportError::InvalidArgument(
                "TorConfig.state_dir cannot be empty".to_string(),
            ));
        }
        if self.cache_dir.as_os_str().is_empty() {
            return Err(TransportError::InvalidArgument(
                "TorConfig.cache_dir cannot be empty".to_string(),
            ));
        }
        if self.onion_port == 0 {
            return Err(TransportError::InvalidArgument(
                "TorConfig.onion_port cannot be 0".to_string(),
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(TransportError::InvalidArgument(
                "TorConfig.connect_timeout must be > 0".to_string(),
            ));
        }
        self.hs_nickname
            .parse::<HsNickname>()
            .map_err(|e| TransportError::InvalidArgument(format!("invalid hs_nickname: {e}")))?;
        Ok(())
    }
}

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

struct TorPeerSession {
    id: u64,
    writer: Mutex<(BoxedWriter, CipherState)>,
    rpc_sem: Arc<Semaphore>,
    reader_abort: Mutex<Option<AbortHandle>>,
    delivery_abort: Mutex<Option<AbortHandle>>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum LifecycleState {
    #[default]
    Stopped,
    Starting,
    Running,
}

#[derive(Default)]
struct TorLifecycle {
    state: LifecycleState,
    generation: u64,
    tasks: Vec<JoinHandle<()>>,
    tor_client: Option<Arc<TorClient<tor_rtcompat::PreferredRuntime>>>,
    onion_service: Option<Arc<RunningOnionService>>,
}

struct TorInner {
    config: TorConfig,
    auth: Arc<dyn FrameAuthenticator>,
    credits: Arc<CreditGate>,
    blob_responder: Option<Arc<dyn BlobRangeResponder>>,
    commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    local_onion_addr: RwLock<Option<String>>,
    events_tx: broadcast::Sender<PeerEvent>,
    sessions: RwLock<HashMap<PeerId, Arc<TorPeerSession>>>,
    pending_rpcs: PendingRpcMap,
    next_req_id: AtomicU64,
    next_session_id: AtomicU64,
    public_handles: AtomicUsize,
    handshake_sem: Arc<Semaphore>,
    lifecycle: Mutex<TorLifecycle>,
}

/// Stage 3 anonymous Tor (`arti`) transport over mutually authenticated,
/// ChaCha20Poly1305-encrypted v3 onion service streams.
///
/// Note on authorization: [`crate::Ed25519Authenticator`] authenticates each
/// peer's [`PeerId`] cryptographically, while its default `authorize_peer`
/// accepts any valid key. Applications that restrict which peers may connect
/// or fetch data must supply a custom [`FrameAuthenticator::authorize_peer`]
/// and enforce group membership in [`BlobRangeResponder`] and
/// [`CommitFetchResponder`] using the authenticated `from: PeerId`.
///
/// Dropping the last public [`TorTransport`] handle (or calling
/// [`TorTransport::shutdown`]) stops the onion service and background tasks.
pub struct TorTransport {
    inner: Arc<TorInner>,
}

impl Clone for TorTransport {
    fn clone(&self) -> Self {
        self.inner.public_handles.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl TorTransport {
    /// Create a new [`TorTransport`] with default `CreditGate` and no responders.
    pub fn new(config: TorConfig, auth: Arc<dyn FrameAuthenticator>) -> Self {
        Self::with_responders(config, auth, CreditGate::default(), None, None)
    }

    /// Create a new [`TorTransport`] with explicit credit gate and responders.
    pub fn with_responders(
        config: TorConfig,
        auth: Arc<dyn FrameAuthenticator>,
        credits: CreditGate,
        blob_responder: Option<Arc<dyn BlobRangeResponder>>,
        commit_responder: Option<Arc<dyn CommitFetchResponder>>,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(TorInner {
                config,
                auth,
                credits: Arc::new(credits),
                blob_responder,
                commit_responder,
                local_onion_addr: RwLock::new(None),
                events_tx,
                sessions: RwLock::new(HashMap::new()),
                pending_rpcs: Arc::new(Mutex::new(HashMap::new())),
                next_req_id: AtomicU64::new(1),
                next_session_id: AtomicU64::new(1),
                public_handles: AtomicUsize::new(1),
                handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
                lifecycle: Mutex::new(TorLifecycle::default()),
            }),
        }
    }

    /// Local [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        self.inner.auth.peer_id()
    }

    /// Shared [`CreditGate`] for flow control.
    pub fn credits(&self) -> Arc<CreditGate> {
        Arc::clone(&self.inner.credits)
    }

    /// Local `<56-char-v3>.onion:<port>` address once [`MeshTransport::start`]
    /// has launched the onion service.
    ///
    /// Note that the address is populated immediately upon onion service
    /// launch while Tor descriptor upload and network reachability complete
    /// asynchronously.
    pub async fn local_onion_addr(&self) -> Option<String> {
        self.inner.local_onion_addr.read().await.clone()
    }

    /// Dial a peer's v3 `.onion:<port>` address over Tor, perform mutual
    /// X25519 + Ed25519 authentication, and register the session.
    pub async fn connect(
        &self,
        onion_addr: &str,
        expected_peer_id: Option<PeerId>,
    ) -> Result<PeerId, TransportError> {
        let (host, port) = parse_onion_addr(onion_addr)?;
        let canonical = format!("{host}:{port}");
        let tor_client = {
            let guard = self.inner.lifecycle.lock().await;
            guard.tor_client.clone().ok_or(TransportError::Closed)?
        };
        let stream = tokio::time::timeout(
            self.inner.config.connect_timeout,
            tor_client.connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| {
            TransportError::Io(std::io::Error::other(format!("Tor connect failed: {e}")))
        })?;

        self.connect_stream_with_addr(stream, expected_peer_id, Some(canonical.as_str()))
            .await
    }

    /// Authenticate and register an outbound stream (exposed internally for
    /// deterministic offline duplex testing).
    pub async fn connect_stream<S>(
        &self,
        stream: S,
        expected_peer_id: Option<PeerId>,
    ) -> Result<PeerId, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.connect_stream_with_addr(stream, expected_peer_id, None)
            .await
    }

    async fn connect_stream_with_addr<S>(
        &self,
        stream: S,
        expected_peer_id: Option<PeerId>,
        onion_addr: Option<&str>,
    ) -> Result<PeerId, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (peer_id, rd_cipher, wr_cipher) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            client_handshake(
                &*self.inner.auth,
                &mut rd,
                &mut wr,
                expected_peer_id,
                onion_addr,
            ),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;

        register_session(
            Arc::clone(&self.inner),
            peer_id,
            rd,
            wr,
            rd_cipher,
            wr_cipher,
            None,
        )
        .await?;
        Ok(peer_id)
    }

    /// Authenticate and register an inbound stream (exposed internally for
    /// deterministic offline duplex testing).
    pub async fn accept_stream<S>(&self, stream: S) -> Result<PeerId, TransportError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (peer_id, rd_cipher, wr_cipher) = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            server_handshake(&*self.inner.auth, &mut rd, &mut wr, None),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;

        register_session(
            Arc::clone(&self.inner),
            peer_id,
            rd,
            wr,
            rd_cipher,
            wr_cipher,
            None,
        )
        .await?;
        Ok(peer_id)
    }

    /// Stop the onion service, background tasks, and all active peer sessions.
    pub async fn shutdown(&self) {
        let mut guard = self.inner.lifecycle.lock().await;
        guard.state = LifecycleState::Stopped;
        guard.generation = guard.generation.wrapping_add(1);
        for task in guard.tasks.drain(..) {
            task.abort();
        }
        guard.onion_service = None;
        guard.tor_client = None;
        drop(guard);

        *self.inner.local_onion_addr.write().await = None;

        let drained_sessions: Vec<(PeerId, Arc<TorPeerSession>)> = {
            let mut sessions = self.inner.sessions.write().await;
            sessions.drain().collect()
        };
        for (peer_id, session) in drained_sessions {
            if let Some(handle) = session.reader_abort.lock().await.take() {
                handle.abort();
            }
            let _ = self.inner.events_tx.send(PeerEvent::Disconnected {
                peer_id,
                kind: TransportKind::Tor,
                reason: "shutdown".to_string(),
            });
        }

        let mut pending = self.inner.pending_rpcs.lock().await;
        for (_, tx) in pending.drain() {
            let _ = tx.send(Err(TransportError::Closed));
        }
    }
}

impl Drop for TorTransport {
    fn drop(&mut self) {
        if self.inner.public_handles.fetch_sub(1, Ordering::AcqRel) == 1
            && let Ok(mut guard) = self.inner.lifecycle.try_lock()
        {
            guard.state = LifecycleState::Stopped;
            guard.generation = guard.generation.wrapping_add(1);
            for task in guard.tasks.drain(..) {
                task.abort();
            }
            guard.onion_service = None;
            guard.tor_client = None;
        }
    }
}

#[async_trait]
impl MeshTransport for TorTransport {
    async fn start(&self, local_id: PeerEndpointInfo) -> Result<(), TransportError> {
        if local_id.peer_id != self.inner.auth.peer_id() {
            return Err(TransportError::InvalidArgument(
                "PeerEndpointInfo.peer_id does not match authenticator".to_string(),
            ));
        }
        self.inner.config.validate()?;

        let my_gen = {
            let mut guard = self.inner.lifecycle.lock().await;
            match guard.state {
                LifecycleState::Running => return Ok(()),
                LifecycleState::Starting => {
                    return Err(TransportError::Protocol(
                        "Tor transport is already starting".to_string(),
                    ));
                }
                LifecycleState::Stopped => {
                    guard.state = LifecycleState::Starting;
                    guard.generation = guard.generation.wrapping_add(1);
                    guard.generation
                }
            }
        };

        let reset_on_err = || async {
            let mut guard = self.inner.lifecycle.lock().await;
            if guard.generation == my_gen && guard.state == LifecycleState::Starting {
                guard.state = LifecycleState::Stopped;
            }
        };

        if let Err(e) = ensure_private_dir(&self.inner.config.state_dir) {
            reset_on_err().await;
            return Err(e);
        }
        if let Err(e) = ensure_private_dir(&self.inner.config.cache_dir) {
            reset_on_err().await;
            return Err(e);
        }

        let tor_cfg: TorClientConfig = match TorClientConfigBuilder::from_directories(
            &self.inner.config.state_dir,
            &self.inner.config.cache_dir,
        )
        .build()
        {
            Ok(cfg) => cfg,
            Err(e) => {
                reset_on_err().await;
                return Err(TransportError::InvalidArgument(format!(
                    "Tor config build failed: {e}"
                )));
            }
        };

        let tor_client = match TorClient::create_bootstrapped(tor_cfg).await {
            Ok(client) => client,
            Err(e) => {
                reset_on_err().await;
                return Err(TransportError::Io(std::io::Error::other(format!(
                    "Tor bootstrap failed: {e}"
                ))));
            }
        };

        let hs_nick: HsNickname = match self.inner.config.hs_nickname.parse() {
            Ok(nick) => nick,
            Err(e) => {
                reset_on_err().await;
                return Err(TransportError::InvalidArgument(format!(
                    "invalid hs_nickname: {e}"
                )));
            }
        };
        let hs_cfg = match OnionServiceConfigBuilder::default()
            .nickname(hs_nick)
            .build()
        {
            Ok(cfg) => cfg,
            Err(e) => {
                reset_on_err().await;
                return Err(TransportError::InvalidArgument(format!(
                    "OnionServiceConfig build failed: {e}"
                )));
            }
        };

        let launched = match tor_client.launch_onion_service(hs_cfg) {
            Ok(Some(res)) => res,
            Ok(None) => {
                reset_on_err().await;
                return Err(TransportError::Protocol(
                    "Onion service is disabled in configuration".to_string(),
                ));
            }
            Err(e) => {
                reset_on_err().await;
                return Err(TransportError::Io(std::io::Error::other(format!(
                    "Failed to launch onion service: {e}"
                ))));
            }
        };
        let (onion_service, rend_requests) = launched;

        let Some(onion_host) = onion_service
            .onion_address()
            .map(|id| id.display_unredacted().to_string())
        else {
            reset_on_err().await;
            return Err(TransportError::Protocol(
                "Launched onion service has no .onion address".to_string(),
            ));
        };
        let full_onion_addr = format!("{onion_host}:{}", self.inner.config.onion_port);

        {
            let mut guard = self.inner.lifecycle.lock().await;
            if guard.generation != my_gen {
                drop(onion_service);
                drop(tor_client);
                return Err(TransportError::Closed);
            }
            *self.inner.local_onion_addr.write().await = Some(full_onion_addr.clone());

            let inner = Arc::clone(&self.inner);
            let allowed_port = self.inner.config.onion_port;
            let addr_for_hs = full_onion_addr;
            let accept_task = tokio::spawn(async move {
                let mut stream_requests = Box::pin(handle_rend_requests(rend_requests));
                while let Some(stream_req) = stream_requests.next().await {
                    let port_ok = matches!(
                        stream_req.request(),
                        IncomingStreamRequest::Begin(begin) if begin.port().get() == allowed_port
                    );
                    if !port_ok {
                        let _ = stream_req.reject(End::new_misc()).await;
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&inner.handshake_sem).try_acquire_owned() else {
                        let _ = stream_req.reject(End::new_misc()).await;
                        continue;
                    };
                    let inner_conn = Arc::clone(&inner);
                    let addr_conn = addr_for_hs.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(data_stream) = stream_req.accept(Connected::new_empty()).await {
                            let (mut rd, mut wr) = tokio::io::split(data_stream);
                            if let Ok(Ok((peer_id, rd_cipher, wr_cipher))) = tokio::time::timeout(
                                HANDSHAKE_TIMEOUT,
                                server_handshake(
                                    &*inner_conn.auth,
                                    &mut rd,
                                    &mut wr,
                                    Some(addr_conn.as_str()),
                                ),
                            )
                            .await
                            {
                                let _ = register_session(
                                    inner_conn,
                                    peer_id,
                                    rd,
                                    wr,
                                    rd_cipher,
                                    wr_cipher,
                                    Some(my_gen),
                                )
                                .await;
                            }
                        }
                    });
                }
            });

            guard.state = LifecycleState::Running;
            guard.tor_client = Some(tor_client);
            guard.onion_service = Some(onion_service);
            guard.tasks.retain(|h| !h.is_finished());
            guard.tasks.push(accept_task);
        }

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
        let session = {
            let guard = self.inner.sessions.read().await;
            guard
                .get(peer)
                .cloned()
                .ok_or_else(|| TransportError::PeerNotFound(peer.short_hex()))?
        };
        let mut msg = BytesMut::with_capacity(1 + frame.len());
        msg.put_u8(TAG_CHAT_FRAME);
        msg.extend_from_slice(&frame);
        send_encrypted_record(&session, &msg).await
    }

    async fn fetch_blob_range(
        &self,
        peer: &PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        let encoded_req = encode_blob_range_req(&req)?;
        let session = {
            let guard = self.inner.sessions.read().await;
            guard
                .get(peer)
                .cloned()
                .ok_or_else(|| TransportError::PeerNotFound(peer.short_hex()))?
        };
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_rpcs
            .lock()
            .await
            .insert((*peer, req_id), tx);

        let mut msg = BytesMut::with_capacity(1 + 8 + encoded_req.len());
        msg.put_u8(TAG_BLOB_REQ);
        msg.put_u64(req_id);
        msg.extend_from_slice(&encoded_req);

        if let Err(e) = send_encrypted_record(&session, &msg).await {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
            return Err(e);
        }

        let res = match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(inner)) => inner,
            Ok(Err(_)) => Err(TransportError::Closed),
            Err(_) => Err(TransportError::Timeout),
        };
        if res.is_err() {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
        }
        res
    }

    async fn fetch_commits(
        &self,
        peer: &PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let session = {
            let guard = self.inner.sessions.read().await;
            guard
                .get(peer)
                .cloned()
                .ok_or_else(|| TransportError::PeerNotFound(peer.short_hex()))?
        };
        let encoded_req = encode_commit_fetch_req(&req)?;
        let req_id = self.inner.next_req_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending_rpcs
            .lock()
            .await
            .insert((*peer, req_id), tx);

        let mut msg = BytesMut::with_capacity(1 + 8 + encoded_req.len());
        msg.put_u8(TAG_COMMIT_FETCH_REQ);
        msg.put_u64(req_id);
        msg.extend_from_slice(&encoded_req);

        if let Err(e) = send_encrypted_record(&session, &msg).await {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
            return Err(e);
        }

        let raw_resp = match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(inner)) => inner,
            Ok(Err(_)) => Err(TransportError::Closed),
            Err(_) => Err(TransportError::Timeout),
        };
        if raw_resp.is_err() {
            self.inner
                .pending_rpcs
                .lock()
                .await
                .remove(&(*peer, req_id));
        }
        let resp = decode_commit_fetch_resp(&raw_resp?)?;
        validate_commit_fetch_resp(&resp, req.from_epoch)?;
        Ok(resp)
    }
}

async fn register_session<S>(
    inner: Arc<TorInner>,
    peer_id: PeerId,
    mut rd: ReadHalf<S>,
    wr: WriteHalf<S>,
    rd_cipher: CipherState,
    wr_cipher: CipherState,
    lifecycle_gen: Option<u64>,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Some(expected_gen) = lifecycle_gen {
        let guard = inner.lifecycle.lock().await;
        if guard.state != LifecycleState::Running || guard.generation != expected_gen {
            return Err(TransportError::Closed);
        }
    }

    let session_id = inner.next_session_id.fetch_add(1, Ordering::Relaxed);
    let session = Arc::new(TorPeerSession {
        id: session_id,
        writer: Mutex::new((Box::new(wr), wr_cipher)),
        rpc_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_RPCS_PER_PEER)),
        reader_abort: Mutex::new(None),
        delivery_abort: Mutex::new(None),
    });
    let replaced = {
        let mut guard = inner.sessions.write().await;
        if !guard.contains_key(&peer_id) && guard.len() >= MAX_CONCURRENT_SESSIONS {
            return Err(TransportError::Backpressure);
        }
        guard.insert(peer_id, Arc::clone(&session))
    };
    if let Some(old_session) = replaced {
        if let Some(handle) = old_session.reader_abort.lock().await.take() {
            handle.abort();
        }
        if let Some(handle) = old_session.delivery_abort.lock().await.take() {
            handle.abort();
        }
        let mut pending = inner.pending_rpcs.lock().await;
        let keys: Vec<(PeerId, u64)> = pending
            .keys()
            .filter(|(p, _)| *p == peer_id)
            .copied()
            .collect();
        for key in keys {
            if let Some(tx) = pending.remove(&key) {
                let _ = tx.send(Err(TransportError::Closed));
            }
        }
        drop(pending);
        let _ = inner.events_tx.send(PeerEvent::Disconnected {
            peer_id,
            kind: TransportKind::Tor,
            reason: "replaced by new session".to_string(),
        });
    }
    let _ = inner.events_tx.send(PeerEvent::Connected {
        peer_id,
        kind: TransportKind::Tor,
    });

    let queued_bytes_sem = Arc::new(Semaphore::new(MAX_QUEUED_CHAT_BYTES_PER_PEER));
    let (frame_tx, mut frame_rx) = mpsc::channel::<(Bytes, tokio::sync::OwnedSemaphorePermit)>(
        MAX_QUEUED_CHAT_FRAMES_PER_PEER,
    );
    let inner_deliv = Arc::clone(&inner);
    let delivery_task = tokio::spawn(async move {
        while let Some((body, _permit)) = frame_rx.recv().await {
            let Ok(generation) = inner_deliv.credits.acquire(body.len()).await else {
                break;
            };
            let _ = inner_deliv.events_tx.send(PeerEvent::FrameReceived {
                from: peer_id,
                kind: TransportKind::Tor,
                generation,
                frame: body,
            });
        }
    });
    *session.delivery_abort.lock().await = Some(delivery_task.abort_handle());

    let inner_rd = Arc::clone(&inner);
    let session_rd = Arc::clone(&session);
    let queued_bytes_rd = Arc::clone(&queued_bytes_sem);
    let task = tokio::spawn(async move {
        let mut cipher = rd_cipher;
        let reason = loop {
            match read_encrypted_record(&mut rd, &mut cipher).await {
                Ok(plain) => {
                    if let Err(e) = handle_inbound_plaintext(
                        &inner_rd,
                        &session_rd,
                        &frame_tx,
                        &queued_bytes_rd,
                        peer_id,
                        plain,
                    )
                    .await
                    {
                        break e.to_string();
                    }
                }
                Err(e) => break e.to_string(),
            }
        };
        drop(frame_tx);
        if let Some(handle) = session_rd.delivery_abort.lock().await.take() {
            handle.abort();
        }

        let mut guard = inner_rd.sessions.write().await;
        let was_active = guard
            .get(&peer_id)
            .is_some_and(|current| current.id == session_id);
        if was_active {
            guard.remove(&peer_id);
        }
        drop(guard);

        if was_active {
            let mut pending = inner_rd.pending_rpcs.lock().await;
            let keys: Vec<(PeerId, u64)> = pending
                .keys()
                .filter(|(p, _)| *p == peer_id)
                .copied()
                .collect();
            for key in keys {
                if let Some(tx) = pending.remove(&key) {
                    let _ = tx.send(Err(TransportError::Closed));
                }
            }
            let _ = inner_rd.events_tx.send(PeerEvent::Disconnected {
                peer_id,
                kind: TransportKind::Tor,
                reason,
            });
        }
    });

    *session.reader_abort.lock().await = Some(task.abort_handle());
    let mut lifecycle = inner.lifecycle.lock().await;
    lifecycle.tasks.retain(|h| !h.is_finished());
    lifecycle.tasks.push(task);
    lifecycle.tasks.push(delivery_task);
    Ok(())
}

async fn handle_inbound_plaintext(
    inner: &Arc<TorInner>,
    session: &Arc<TorPeerSession>,
    frame_tx: &mpsc::Sender<(Bytes, tokio::sync::OwnedSemaphorePermit)>,
    queued_bytes_sem: &Arc<Semaphore>,
    from: PeerId,
    plain: Vec<u8>,
) -> Result<(), TransportError> {
    if plain.is_empty() {
        return Err(TransportError::Protocol(
            "empty encrypted record".to_string(),
        ));
    }
    let tag = plain[0];
    let body = &plain[1..];
    match tag {
        TAG_CHAT_FRAME => {
            let body_len = plain.len().saturating_sub(1);
            if body_len > MAX_FRAME_BYTES {
                return Err(TransportError::TooLarge {
                    size: body_len,
                    max: MAX_FRAME_BYTES,
                });
            }
            let permit_count = u32::try_from(body_len).map_err(|_| TransportError::TooLarge {
                size: body_len,
                max: MAX_FRAME_BYTES,
            })?;
            let permit = Arc::clone(queued_bytes_sem)
                .try_acquire_many_owned(permit_count)
                .map_err(|_| TransportError::Backpressure)?;
            let body = Bytes::from(plain).slice(1..);
            frame_tx.try_send((body, permit)).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => TransportError::Backpressure,
                mpsc::error::TrySendError::Closed(_) => TransportError::Closed,
            })?;
            Ok(())
        }
        TAG_BLOB_REQ => {
            if body.len() < 8 {
                return Err(TransportError::Protocol("invalid blob request".to_string()));
            }
            let req_id = u64::from_be_bytes(body[0..8].try_into().expect("8 bytes"));
            let req = match decode_blob_range_req(&body[8..]) {
                Ok(req) => req,
                Err(err) => {
                    let resp = build_rpc_response(TAG_BLOB_RESP, req_id, Err(err));
                    let _ = send_encrypted_record(session, &resp).await;
                    return Ok(());
                }
            };
            let Ok(permit) = Arc::clone(&session.rpc_sem).try_acquire_owned() else {
                let resp =
                    build_rpc_response(TAG_BLOB_RESP, req_id, Err(TransportError::Backpressure));
                let _ = send_encrypted_record(session, &resp).await;
                return Ok(());
            };

            let inner_rpc = Arc::clone(inner);
            let session_rpc = Arc::clone(session);
            tokio::spawn(async move {
                let _permit = permit;
                let result = if let Some(ref responder) = inner_rpc.blob_responder {
                    match tokio::time::timeout(RPC_TIMEOUT, responder.serve_range(from, req)).await
                    {
                        Ok(res) => res,
                        Err(_) => Err(TransportError::Timeout),
                    }
                } else {
                    Err(TransportError::Protocol(
                        "blob responder not configured".to_string(),
                    ))
                };
                let resp = build_rpc_response(TAG_BLOB_RESP, req_id, result);
                let _ = send_encrypted_record(&session_rpc, &resp).await;
            });
            Ok(())
        }
        TAG_BLOB_RESP => {
            if body.len() < 9 {
                return Err(TransportError::Protocol(
                    "invalid blob response".to_string(),
                ));
            }
            let req_id = u64::from_be_bytes(body[0..8].try_into().expect("8 bytes"));
            let status = body[8];
            let payload = &body[9..];
            let result = if status == 0 {
                if payload.len() > MAX_RANGE_RESPONSE_BYTES {
                    Err(TransportError::TooLarge {
                        size: payload.len(),
                        max: MAX_RANGE_RESPONSE_BYTES,
                    })
                } else {
                    Ok(Bytes::copy_from_slice(payload))
                }
            } else {
                let err_slice = &payload[..payload.len().min(MAX_PEER_ERROR_BYTES)];
                Err(TransportError::Protocol(
                    String::from_utf8_lossy(err_slice).to_string(),
                ))
            };
            if let Some(tx) = inner.pending_rpcs.lock().await.remove(&(from, req_id)) {
                let _ = tx.send(result);
            }
            Ok(())
        }
        TAG_COMMIT_FETCH_REQ => {
            if body.len() < 8 {
                return Err(TransportError::Protocol(
                    "invalid commit fetch request".to_string(),
                ));
            }
            let req_id = u64::from_be_bytes(body[0..8].try_into().expect("8 bytes"));
            let req = decode_commit_fetch_req(&body[8..])?;
            let Ok(permit) = Arc::clone(&session.rpc_sem).try_acquire_owned() else {
                let resp = build_rpc_response(
                    TAG_COMMIT_FETCH_RESP,
                    req_id,
                    Err(TransportError::Backpressure),
                );
                let _ = send_encrypted_record(session, &resp).await;
                return Ok(());
            };
            let inner_rpc = Arc::clone(inner);
            let session_rpc = Arc::clone(session);
            tokio::spawn(async move {
                let _permit = permit;
                let result = if let Some(ref responder) = inner_rpc.commit_responder {
                    match tokio::time::timeout(RPC_TIMEOUT, responder.serve_commits(from, req))
                        .await
                    {
                        Ok(res) => {
                            res.and_then(|resp| encode_commit_fetch_resp(&resp).map(Bytes::from))
                        }
                        Err(_) => Err(TransportError::Timeout),
                    }
                } else {
                    Err(TransportError::Protocol(
                        "commit responder not configured".to_string(),
                    ))
                };
                let resp = build_rpc_response(TAG_COMMIT_FETCH_RESP, req_id, result);
                let _ = send_encrypted_record(&session_rpc, &resp).await;
            });
            Ok(())
        }
        TAG_COMMIT_FETCH_RESP => {
            if body.len() < 9 {
                return Err(TransportError::Protocol(
                    "invalid commit fetch response".to_string(),
                ));
            }
            let req_id = u64::from_be_bytes(body[0..8].try_into().expect("8 bytes"));
            let status = body[8];
            let payload = &body[9..];
            let result = if status == 0 {
                if payload.len() > MAX_COMMIT_FETCH_RESPONSE_BYTES {
                    Err(TransportError::TooLarge {
                        size: payload.len(),
                        max: MAX_COMMIT_FETCH_RESPONSE_BYTES,
                    })
                } else {
                    Ok(Bytes::copy_from_slice(payload))
                }
            } else {
                let err_slice = &payload[..payload.len().min(MAX_PEER_ERROR_BYTES)];
                Err(TransportError::Protocol(
                    String::from_utf8_lossy(err_slice).to_string(),
                ))
            };
            if let Some(tx) = inner.pending_rpcs.lock().await.remove(&(from, req_id)) {
                let _ = tx.send(result);
            }
            Ok(())
        }
        other => Err(TransportError::Protocol(format!(
            "unknown record tag: {other}"
        ))),
    }
}

fn build_rpc_response(tag: u8, req_id: u64, result: Result<Bytes, TransportError>) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(tag);
    out.extend_from_slice(&req_id.to_be_bytes());
    match result {
        Ok(bytes) => {
            out.push(0);
            out.extend_from_slice(&bytes);
        }
        Err(err) => {
            out.push(1);
            let msg = err.to_string();
            let capped = &msg.as_bytes()[..msg.len().min(MAX_PEER_ERROR_BYTES)];
            out.extend_from_slice(capped);
        }
    }
    out
}

async fn send_encrypted_record(
    session: &TorPeerSession,
    plaintext: &[u8],
) -> Result<(), TransportError> {
    let mut guard = session.writer.lock().await;
    let (wr, cipher) = &mut *guard;
    let sealed = cipher.seal(plaintext)?;
    let len = u32::try_from(sealed.len()).map_err(|_| TransportError::TooLarge {
        size: sealed.len(),
        max: MAX_RANGE_RESPONSE_BYTES.max(MAX_COMMIT_FETCH_RESPONSE_BYTES),
    })?;
    tokio::time::timeout(WRITE_TIMEOUT, async {
        wr.write_all(&len.to_be_bytes()).await?;
        wr.write_all(&sealed).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout)?
    .map_err(TransportError::Io)
}

async fn read_encrypted_record<R: AsyncRead + Unpin>(
    rd: &mut R,
    cipher: &mut CipherState,
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    rd.read_exact(&mut len_buf)
        .await
        .map_err(TransportError::Io)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let max_cipher = MAX_RANGE_RESPONSE_BYTES.max(MAX_COMMIT_FETCH_RESPONSE_BYTES) + 256;
    if len == 0 || len > max_cipher {
        return Err(TransportError::TooLarge {
            size: len,
            max: max_cipher,
        });
    }
    let mut buf = vec![0u8; len];
    rd.read_exact(&mut buf).await.map_err(TransportError::Io)?;
    cipher.open(&buf)
}

fn handshake_transcript(
    role_label: &[u8],
    client_ephem: &[u8; 32],
    server_ephem: &[u8; 32],
    client_peer_id: &PeerId,
    server_peer_id: &PeerId,
    onion_addr: Option<&str>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HANDSHAKE_DOMAIN);
    hasher.update(role_label);
    hasher.update(client_ephem);
    hasher.update(server_ephem);
    hasher.update(&client_peer_id.0);
    hasher.update(&server_peer_id.0);
    let addr_bytes = onion_addr.unwrap_or("").as_bytes();
    let addr_len = u16::try_from(addr_bytes.len()).unwrap_or(u16::MAX);
    hasher.update(&addr_len.to_be_bytes());
    hasher.update(&addr_bytes[..addr_len as usize]);
    *hasher.finalize().as_bytes()
}

fn derive_session_keys(shared_secret: &[u8; 32], transcript: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut c2s_hasher = blake3::Hasher::new_keyed(shared_secret);
    c2s_hasher.update(b"c2s");
    c2s_hasher.update(transcript);
    let c2s = *c2s_hasher.finalize().as_bytes();

    let mut s2c_hasher = blake3::Hasher::new_keyed(shared_secret);
    s2c_hasher.update(b"s2c");
    s2c_hasher.update(transcript);
    let s2c = *s2c_hasher.finalize().as_bytes();

    (c2s, s2c)
}

async fn write_handshake_msg<W: AsyncWrite + Unpin>(
    wr: &mut W,
    bytes: &[u8],
) -> Result<(), TransportError> {
    if bytes.len() > MAX_HANDSHAKE_BYTES {
        return Err(TransportError::TooLarge {
            size: bytes.len(),
            max: MAX_HANDSHAKE_BYTES,
        });
    }
    let len = bytes.len() as u16;
    wr.write_all(&len.to_be_bytes())
        .await
        .map_err(TransportError::Io)?;
    wr.write_all(bytes).await.map_err(TransportError::Io)?;
    wr.flush().await.map_err(TransportError::Io)
}

async fn read_handshake_msg<R: AsyncRead + Unpin>(
    rd: &mut R,
    expected_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 2];
    rd.read_exact(&mut len_buf)
        .await
        .map_err(TransportError::Io)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > MAX_HANDSHAKE_BYTES || len != expected_len {
        return Err(TransportError::Protocol(format!(
            "unexpected handshake message length: {len}"
        )));
    }
    let mut buf = vec![0u8; len];
    rd.read_exact(&mut buf).await.map_err(TransportError::Io)?;
    Ok(buf)
}

async fn client_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    auth: &dyn FrameAuthenticator,
    rd: &mut R,
    wr: &mut W,
    expected_peer_id: Option<PeerId>,
    onion_addr: Option<&str>,
) -> Result<(PeerId, CipherState, CipherState), TransportError> {
    let client_secret = EphemeralSecret::random_from_rng(rand::thread_rng());
    let client_ephem = *PublicKey::from(&client_secret).as_bytes();
    let client_peer_id = auth.peer_id();

    let mut client_hello = Vec::with_capacity(32 + 32);
    client_hello.extend_from_slice(&client_ephem);
    client_hello.extend_from_slice(&client_peer_id.0);
    write_handshake_msg(wr, &client_hello).await?;

    let server_hello = read_handshake_msg(rd, 32 + 32 + 64).await?;
    let mut server_ephem = [0u8; 32];
    server_ephem.copy_from_slice(&server_hello[0..32]);
    let mut server_peer_bytes = [0u8; 32];
    server_peer_bytes.copy_from_slice(&server_hello[32..64]);
    let server_peer_id = PeerId(server_peer_bytes);
    let mut server_sig = [0u8; 64];
    server_sig.copy_from_slice(&server_hello[64..128]);

    if let Some(expected) = expected_peer_id
        && server_peer_id != expected
    {
        return Err(TransportError::EndpointMismatch {
            expected: expected.short_hex(),
            actual: server_peer_id.short_hex(),
        });
    }
    auth.authorize_peer(&server_peer_id)?;

    let server_transcript = handshake_transcript(
        b"server",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    auth.verify_peer_signature(&server_peer_id, &server_transcript, &server_sig)?;

    let client_transcript = handshake_transcript(
        b"client",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    let client_sig = auth.sign_challenge(&client_transcript)?;
    write_handshake_msg(wr, &client_sig).await?;

    let shared_secret = client_secret.diffie_hellman(&PublicKey::from(server_ephem));
    if !shared_secret.was_contributory() {
        return Err(TransportError::AuthFailed(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    let mut shared = shared_secret.to_bytes();
    let keys_transcript = handshake_transcript(
        b"keys",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    let (mut c2s, mut s2c) = derive_session_keys(&shared, &keys_transcript);
    let rd_cipher = CipherState::new(s2c);
    let wr_cipher = CipherState::new(c2s);
    shared.zeroize();
    c2s.zeroize();
    s2c.zeroize();

    Ok((server_peer_id, rd_cipher, wr_cipher))
}

async fn server_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    auth: &dyn FrameAuthenticator,
    rd: &mut R,
    wr: &mut W,
    onion_addr: Option<&str>,
) -> Result<(PeerId, CipherState, CipherState), TransportError> {
    let client_hello = read_handshake_msg(rd, 32 + 32).await?;
    let mut client_ephem = [0u8; 32];
    client_ephem.copy_from_slice(&client_hello[0..32]);
    let mut client_peer_bytes = [0u8; 32];
    client_peer_bytes.copy_from_slice(&client_hello[32..64]);
    let client_peer_id = PeerId(client_peer_bytes);
    auth.authorize_peer(&client_peer_id)?;

    let server_secret = EphemeralSecret::random_from_rng(rand::thread_rng());
    let server_ephem = *PublicKey::from(&server_secret).as_bytes();
    let server_peer_id = auth.peer_id();
    let server_transcript = handshake_transcript(
        b"server",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    let server_sig = auth.sign_challenge(&server_transcript)?;

    let mut server_hello = Vec::with_capacity(32 + 32 + 64);
    server_hello.extend_from_slice(&server_ephem);
    server_hello.extend_from_slice(&server_peer_id.0);
    server_hello.extend_from_slice(&server_sig);
    write_handshake_msg(wr, &server_hello).await?;

    let client_auth = read_handshake_msg(rd, 64).await?;
    let mut client_sig = [0u8; 64];
    client_sig.copy_from_slice(&client_auth);

    let client_transcript = handshake_transcript(
        b"client",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    auth.verify_peer_signature(&client_peer_id, &client_transcript, &client_sig)?;

    let shared_secret = server_secret.diffie_hellman(&PublicKey::from(client_ephem));
    if !shared_secret.was_contributory() {
        return Err(TransportError::AuthFailed(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    let mut shared = shared_secret.to_bytes();
    let keys_transcript = handshake_transcript(
        b"keys",
        &client_ephem,
        &server_ephem,
        &client_peer_id,
        &server_peer_id,
        onion_addr,
    );
    let (mut c2s, mut s2c) = derive_session_keys(&shared, &keys_transcript);
    let rd_cipher = CipherState::new(c2s);
    let wr_cipher = CipherState::new(s2c);
    shared.zeroize();
    c2s.zeroize();
    s2c.zeroize();

    Ok((client_peer_id, rd_cipher, wr_cipher))
}

fn ensure_private_dir(path: &Path) -> Result<(), TransportError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(TransportError::InvalidArgument(
                    "Tor directory path must not be a symlink".to_string(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TransportError::Io(e)),
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(TransportError::Io)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(TransportError::Io)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path).map_err(TransportError::Io)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credits::SharedCreditGate;
    use crate::types::Ed25519Authenticator;

    #[test]
    #[cfg(unix)]
    fn ensure_private_dir_sets_0700_and_tightens_existing() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "mesh_p2p_dir_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let fresh = base.join("fresh");
        ensure_private_dir(&fresh).expect("create fresh");
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let loose = base.join("loose");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&loose).expect("tighten loose");
        let mode2 = std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o700);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_rejects_symlink() {
        let base = std::env::temp_dir().join(format!(
            "mesh_chat_p2p_tor_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = ensure_private_dir(&link).unwrap_err();
        assert!(matches!(err, TransportError::InvalidArgument(_)));

        let _ = std::fs::remove_dir_all(&base);
    }

    struct NoopCommitResponder;

    #[async_trait]
    impl CommitFetchResponder for NoopCommitResponder {
        async fn serve_commits(
            &self,
            _from: PeerId,
            _req: CommitFetchRequest,
        ) -> Result<CommitFetchResponse, TransportError> {
            Ok(CommitFetchResponse {
                commits: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn credits_exhaustion_does_not_block_rpcs_on_tor_session() {
        let auth_a = Arc::new(Ed25519Authenticator::from_seed([0x11; 32]));
        let auth_b: Arc<dyn FrameAuthenticator> =
            Arc::new(Ed25519Authenticator::from_seed([0x22; 32]));
        let credits_b = SharedCreditGate::new(CreditGate::new(1, MAX_FRAME_BYTES));

        let inner_b = Arc::new(TorInner {
            config: TorConfig::new(PathBuf::from("/tmp/s"), PathBuf::from("/tmp/c")),
            auth: Arc::clone(&auth_b),
            credits: credits_b.clone(),
            events_tx: broadcast::channel(16).0,
            blob_responder: None,
            commit_responder: Some(Arc::new(NoopCommitResponder)),
            local_onion_addr: RwLock::new(None),
            sessions: RwLock::new(HashMap::new()),
            pending_rpcs: Arc::new(Mutex::new(HashMap::new())),
            next_req_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
            handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            lifecycle: Mutex::new(TorLifecycle {
                state: LifecycleState::Running,
                generation: 1,
                ..Default::default()
            }),
            public_handles: AtomicUsize::new(1),
        });

        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (mut c_rd, mut c_wr) = tokio::io::split(client_stream);
        let (mut s_rd, mut s_wr) = tokio::io::split(server_stream);

        let (c_res, s_res) = tokio::join!(
            client_handshake(&*auth_a, &mut c_rd, &mut c_wr, None, None),
            server_handshake(&*auth_b, &mut s_rd, &mut s_wr, None),
        );
        let (peer_b_id, mut c_rd_cipher, mut c_wr_cipher) = c_res.unwrap();
        let (peer_a_id, s_rd_cipher, s_wr_cipher) = s_res.unwrap();
        assert_eq!(peer_b_id, auth_b.peer_id());

        let mut events_rx = inner_b.events_tx.subscribe();
        register_session(
            Arc::clone(&inner_b),
            peer_a_id,
            s_rd,
            s_wr,
            s_rd_cipher,
            s_wr_cipher,
            Some(1),
        )
        .await
        .unwrap();

        // Exhaust all credits before sending a chat frame.
        let held_gen = credits_b.acquire(MAX_FRAME_BYTES).await.unwrap();

        let mut chat_plain = vec![TAG_CHAT_FRAME];
        chat_plain.extend_from_slice(b"queued-chat");
        let enc_chat = c_wr_cipher.seal(&chat_plain).unwrap();
        let chat_len = u32::try_from(enc_chat.len()).unwrap();
        c_wr.write_all(&chat_len.to_be_bytes()).await.unwrap();
        c_wr.write_all(&enc_chat).await.unwrap();

        // Now send a CommitFetchReq; it must be answered immediately without waiting
        // for chat frame credits.
        let mut rpc_plain = vec![TAG_COMMIT_FETCH_REQ];
        rpc_plain.extend_from_slice(&42u64.to_be_bytes());
        rpc_plain.extend_from_slice(
            &encode_commit_fetch_req(&CommitFetchRequest {
                group_id: [0xAB; 32].to_vec(),
                from_epoch: 0,
            })
            .unwrap(),
        );
        let enc_rpc = c_wr_cipher.seal(&rpc_plain).unwrap();
        let rpc_len = u32::try_from(enc_rpc.len()).unwrap();
        c_wr.write_all(&rpc_len.to_be_bytes()).await.unwrap();
        c_wr.write_all(&enc_rpc).await.unwrap();
        c_wr.flush().await.unwrap();

        // Skip PeerEvent::Connected first.
        let first_evt = events_rx.recv().await.unwrap();
        assert!(matches!(first_evt, PeerEvent::Connected { .. }));

        let resp_wire = tokio::time::timeout(
            Duration::from_secs(2),
            read_encrypted_record(&mut c_rd, &mut c_rd_cipher),
        )
        .await
        .expect("RPC response must not be head-of-line blocked")
        .unwrap();
        assert_eq!(resp_wire[0], TAG_COMMIT_FETCH_RESP);
        assert_eq!(&resp_wire[1..9], &42u64.to_be_bytes());

        // Grant credits and verify the queued chat frame arrives.
        assert!(credits_b.grant_credits(held_gen, 1, MAX_FRAME_BYTES));
        let chat_evt = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match chat_evt {
            PeerEvent::FrameReceived { frame, .. } => {
                assert_eq!(frame.as_ref(), b"queued-chat");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn chat_flood_beyond_queue_limit_triggers_backpressure_and_aborts_delivery() {
        let auth_a = Arc::new(Ed25519Authenticator::from_seed([0x31; 32]));
        let auth_b: Arc<dyn FrameAuthenticator> =
            Arc::new(Ed25519Authenticator::from_seed([0x42; 32]));
        let credits_b = SharedCreditGate::new(CreditGate::new(1, MAX_FRAME_BYTES));

        let inner_b = Arc::new(TorInner {
            config: TorConfig::new(PathBuf::from("/tmp/s2"), PathBuf::from("/tmp/c2")),
            auth: Arc::clone(&auth_b),
            credits: credits_b.clone(),
            events_tx: broadcast::channel(16).0,
            blob_responder: None,
            commit_responder: None,
            local_onion_addr: RwLock::new(None),
            sessions: RwLock::new(HashMap::new()),
            pending_rpcs: Arc::new(Mutex::new(HashMap::new())),
            next_req_id: AtomicU64::new(1),
            next_session_id: AtomicU64::new(1),
            handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            lifecycle: Mutex::new(TorLifecycle {
                state: LifecycleState::Running,
                generation: 1,
                ..Default::default()
            }),
            public_handles: AtomicUsize::new(1),
        });

        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let (mut c_rd, mut c_wr) = tokio::io::split(client_stream);
        let (mut s_rd, mut s_wr) = tokio::io::split(server_stream);

        let (c_res, s_res) = tokio::join!(
            client_handshake(&*auth_a, &mut c_rd, &mut c_wr, None, None),
            server_handshake(&*auth_b, &mut s_rd, &mut s_wr, None),
        );
        let (_, _, mut c_wr_cipher) = c_res.unwrap();
        let (peer_a_id, s_rd_cipher, s_wr_cipher) = s_res.unwrap();

        let mut events_rx = inner_b.events_tx.subscribe();
        register_session(
            Arc::clone(&inner_b),
            peer_a_id,
            s_rd,
            s_wr,
            s_rd_cipher,
            s_wr_cipher,
            Some(1),
        )
        .await
        .unwrap();

        let first_evt = events_rx.recv().await.unwrap();
        assert!(matches!(first_evt, PeerEvent::Connected { .. }));

        // Exhaust all credits so delivery_task stalls on the first frame.
        let held_gen = credits_b.acquire(MAX_FRAME_BYTES).await.unwrap();

        // Send enough frames to fill delivery_task's current acquire (1) + channel (64) + 1 overflow.
        for i in 0..(MAX_QUEUED_CHAT_FRAMES_PER_PEER + 2) {
            let mut chat_plain = vec![TAG_CHAT_FRAME];
            chat_plain.extend_from_slice(format!("flood-{i}").as_bytes());
            let enc_chat = c_wr_cipher.seal(&chat_plain).unwrap();
            let chat_len = u32::try_from(enc_chat.len()).unwrap();
            c_wr.write_all(&chat_len.to_be_bytes()).await.unwrap();
            c_wr.write_all(&enc_chat).await.unwrap();
        }
        c_wr.flush().await.unwrap();

        // Overflowing the bounded queue must close the session with Backpressure.
        let disc_evt = tokio::time::timeout(Duration::from_secs(2), events_rx.recv())
            .await
            .expect("session must disconnect on queue overflow")
            .unwrap();
        match disc_evt {
            PeerEvent::Disconnected { reason, .. } => {
                assert!(
                    reason.contains("backpressure"),
                    "expected backpressure disconnect reason, got: {reason}"
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // Granting credits after disconnect must not emit stale frames because delivery_task was aborted.
        assert!(credits_b.grant_credits(held_gen, 1, MAX_FRAME_BYTES));
        let post_disc = tokio::time::timeout(Duration::from_millis(100), events_rx.recv()).await;
        assert!(
            post_disc.is_err(),
            "aborted delivery task must not emit frames after disconnect"
        );
    }
}
