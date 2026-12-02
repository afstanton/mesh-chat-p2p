#![allow(clippy::missing_safety_doc)]

mod carrier_ffi;
mod dart_dl;
mod iroh_ffi;
mod tor_ffi;

pub use tor_ffi::*;

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use mesh_chat_p2p::limits::{CARRIER_MAX_GROUP_ID_BYTES, CARRIER_MAX_GROUPS, MAX_FRAME_BYTES};
use mesh_chat_p2p::wire::encode_commit_fetch_resp;
use mesh_chat_p2p::{
    CarrierCache, CommitFetchRequest, CommitFetchResponder, CommitFetchResponse, CreditGate,
    Ed25519Authenticator, FrameAuthenticator, LanTransport, MeshTransport, PeerEndpointInfo,
    PeerEvent, PeerId, TransportError, TransportKind, validate_ble_frame,
};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

pub const MESH_P2P_OK: i32 = 0;
pub const MESH_P2P_ERR_INTERNAL: i32 = 1;
pub const MESH_P2P_ERR_INVALID_ARG: i32 = 2;
pub const MESH_P2P_ERR_TOO_LARGE: i32 = 3;
pub const MESH_P2P_ERR_AUTH: i32 = 4;
pub const MESH_P2P_ERR_ENDPOINT_MISMATCH: i32 = 5;
pub const MESH_P2P_ERR_PEER_NOT_FOUND: i32 = 6;
pub const MESH_P2P_ERR_TIMEOUT: i32 = 7;
pub const MESH_P2P_ERR_PROTOCOL: i32 = 8;
pub const MESH_P2P_ERR_PANIC: i32 = 9;
pub const MESH_P2P_ERR_POISONED: i32 = 10;

const MAX_ADDR_BYTES: usize = 256;
const MAX_PORT_MSG_BYTES: usize = 1024 * 1024 + 256;
/// Strictly below `LanTransport`'s 256-slot broadcast channel so in-flight
/// `FrameReceived` events cannot lag and leak credits.
const MAX_CREDIT_FRAMES_LIMIT: usize = 200;

const EVT_DISCOVERED: u8 = 0x01;
const EVT_CONNECTED: u8 = 0x02;
const EVT_DISCONNECTED: u8 = 0x03;
const EVT_FRAME_RECEIVED: u8 = 0x04;
const EVT_RPC_RESULT: u8 = 0x05;

thread_local! {
    static LAST_ERROR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| slot.borrow_mut().clear());
}

pub(crate) fn set_last_error(msg: impl Into<String>) {
    let sanitized: Vec<u8> = msg
        .into()
        .into_bytes()
        .into_iter()
        .map(|b| if b == 0 { b' ' } else { b })
        .collect();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = sanitized);
}

pub(crate) fn extract_panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

pub(crate) fn map_transport_error(err: &TransportError) -> i32 {
    match err {
        TransportError::InvalidArgument(_) => MESH_P2P_ERR_INVALID_ARG,
        TransportError::TooLarge { .. } => MESH_P2P_ERR_TOO_LARGE,
        TransportError::AuthFailed(_) => MESH_P2P_ERR_AUTH,
        TransportError::EndpointMismatch { .. } => MESH_P2P_ERR_ENDPOINT_MISMATCH,
        TransportError::PeerNotFound(_) => MESH_P2P_ERR_PEER_NOT_FOUND,
        TransportError::Timeout => MESH_P2P_ERR_TIMEOUT,
        TransportError::Backpressure
        | TransportError::Protocol(_)
        | TransportError::Io(_)
        | TransportError::Closed => MESH_P2P_ERR_PROTOCOL,
    }
}

pub(crate) const MAX_GROUP_COMMIT_PEERS: usize = 256;

pub(crate) struct CarrierCommitResponder {
    pub(crate) cache: Arc<Mutex<CarrierCache>>,
    pub(crate) allowed_peers_by_group: Arc<Mutex<HashMap<Vec<u8>, HashSet<PeerId>>>>,
}

#[async_trait]
impl CommitFetchResponder for CarrierCommitResponder {
    async fn serve_commits(
        &self,
        from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        {
            let allowed = self.allowed_peers_by_group.lock().map_err(|_| {
                TransportError::Protocol("commit peer allowlist mutex poisoned".to_string())
            })?;
            let is_member = allowed
                .get(&req.group_id)
                .is_some_and(|set| set.contains(&from));
            if !is_member {
                return Err(TransportError::AuthFailed(
                    "peer not authorized for group commits".to_string(),
                ));
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let guard = self
            .cache
            .lock()
            .map_err(|_| TransportError::Protocol("carrier cache mutex poisoned".to_string()))?;
        let commits = guard.commits_from_epoch(&req.group_id, req.from_epoch, now);
        Ok(CommitFetchResponse { commits })
    }
}

pub(crate) fn update_group_commit_peers(
    map: &Mutex<HashMap<Vec<u8>, HashSet<PeerId>>>,
    group_id: Vec<u8>,
    peers: Vec<PeerId>,
) -> Result<(), i32> {
    let mut guard = map.lock().map_err(|_| {
        set_last_error("commit peer allowlist mutex poisoned");
        MESH_P2P_ERR_INTERNAL
    })?;
    if peers.is_empty() {
        guard.remove(&group_id);
        return Ok(());
    }
    if !guard.contains_key(&group_id) && guard.len() >= CARRIER_MAX_GROUPS {
        set_last_error(format!(
            "group commit allowlist limit reached ({CARRIER_MAX_GROUPS})"
        ));
        return Err(MESH_P2P_ERR_TOO_LARGE);
    }
    guard.insert(group_id, peers.into_iter().collect());
    Ok(())
}

pub(crate) unsafe fn read_peer_list_32(ptr: *const u8, count: usize) -> Result<Vec<PeerId>, i32> {
    if count > MAX_GROUP_COMMIT_PEERS {
        set_last_error(format!(
            "peer count {count} exceeds ceiling {MAX_GROUP_COMMIT_PEERS}"
        ));
        return Err(MESH_P2P_ERR_TOO_LARGE);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let total = count * 32;
    // SAFETY: Caller guarantees `ptr` is valid for `total` bytes.
    let bytes = unsafe { read_bytes(ptr, total, MAX_GROUP_COMMIT_PEERS * 32) }?;
    let mut out = Vec::with_capacity(count);
    for &chunk in bytes.as_chunks::<32>().0 {
        out.push(PeerId(chunk));
    }
    Ok(out)
}

struct LanHandleInner {
    runtime: Runtime,
    transport: Arc<LanTransport>,
    credits: Arc<CreditGate>,
    carrier: Arc<Mutex<CarrierCache>>,
    commit_peers: Arc<Mutex<HashMap<Vec<u8>, HashSet<PeerId>>>>,
    peer_id: PeerId,
    dart_port: Arc<AtomicI64>,
    forwarder: Option<JoinHandle<()>>,
}

pub struct LanTransportHandle {
    inner: Option<LanHandleInner>,
    poisoned: bool,
}

pub(crate) fn ffi_guard(op_name: &str, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_P2P_ERR_PANIC
        }
    }
}

fn ffi_guard_lan(op_name: &str, handle: *mut LanTransportHandle, f: impl FnOnce() -> i32) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            if !handle.is_null() {
                // SAFETY: Caller guarantees `handle` is valid.
                unsafe {
                    (*handle).poisoned = true;
                }
            }
            set_last_error(format!(
                "panic in {op_name}: {}",
                extract_panic_message(payload)
            ));
            MESH_P2P_ERR_PANIC
        }
    }
}

fn with_lan_mut<T>(
    handle: *mut LanTransportHandle,
    f: impl FnOnce(&mut LanHandleInner) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null LanTransportHandle");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("LanTransportHandle is poisoned after an earlier native panic");
        return Err(MESH_P2P_ERR_POISONED);
    }
    let Some(ref mut inner) = wrapper.inner else {
        set_last_error("LanTransportHandle has been freed");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    };
    f(inner)
}

pub(crate) unsafe fn read_bytes<'a>(
    ptr: *const u8,
    len: usize,
    max: usize,
) -> Result<&'a [u8], i32> {
    if len > max {
        set_last_error(format!("input length {len} exceeds maximum {max}"));
        return Err(MESH_P2P_ERR_TOO_LARGE);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        set_last_error("null input buffer");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `ptr..ptr+len` is valid.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

pub(crate) unsafe fn read_fixed_32(
    ptr: *const u8,
    len: usize,
    label: &str,
) -> Result<[u8; 32], i32> {
    if len != 32 {
        set_last_error(format!("{label} must be 32 bytes, got {len}"));
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    if ptr.is_null() {
        set_last_error(format!("null {label}"));
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    // SAFETY: `len == 32` and `ptr` checked non-null.
    let slice = unsafe { std::slice::from_raw_parts(ptr, 32) };
    let mut out = [0u8; 32];
    out.copy_from_slice(slice);
    Ok(out)
}

pub(crate) unsafe fn write_owned_bytes(
    bytes: Vec<u8>,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> Result<(), i32> {
    if out_buf.is_null() || out_len.is_null() {
        set_last_error("null output buffer pointer");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    let len = bytes.len();
    let boxed = bytes.into_boxed_slice();
    let ptr = Box::into_raw(boxed) as *mut u8;
    // SAFETY: Output pointers checked non-null.
    unsafe {
        *out_buf = ptr;
        *out_len = len;
    }
    Ok(())
}

fn kind_tag(kind: TransportKind) -> u8 {
    match kind {
        TransportKind::InMemory => 0,
        TransportKind::Lan => 1,
        TransportKind::Ble => 2,
        TransportKind::Iroh => 3,
        TransportKind::Tor => 4,
    }
}

pub(crate) type EncodedEvent = (Vec<u8>, Option<(u64, usize)>);

pub(crate) fn encode_event(event: PeerEvent) -> Result<EncodedEvent, (u64, usize)> {
    match event {
        PeerEvent::Discovered {
            peer_id,
            kind,
            addrs,
        } => {
            let joined = addrs
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let bytes = joined.as_bytes();
            let mut out = Vec::with_capacity(1 + 32 + 1 + 4 + bytes.len());
            out.push(EVT_DISCOVERED);
            out.extend_from_slice(&peer_id.0);
            out.push(kind_tag(kind));
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            Ok((out, None))
        }
        PeerEvent::Connected { peer_id, kind } => {
            let mut out = Vec::with_capacity(1 + 32 + 1);
            out.push(EVT_CONNECTED);
            out.extend_from_slice(&peer_id.0);
            out.push(kind_tag(kind));
            Ok((out, None))
        }
        PeerEvent::Disconnected {
            peer_id,
            kind,
            reason,
        } => {
            let bytes = reason.as_bytes();
            let mut out = Vec::with_capacity(1 + 32 + 1 + 4 + bytes.len());
            out.push(EVT_DISCONNECTED);
            out.extend_from_slice(&peer_id.0);
            out.push(kind_tag(kind));
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            Ok((out, None))
        }
        PeerEvent::FrameReceived {
            from,
            kind,
            generation,
            frame,
        } => {
            let frame_len = frame.len();
            let mut out = Vec::with_capacity(1 + 32 + 1 + 8 + 4 + frame_len);
            out.push(EVT_FRAME_RECEIVED);
            out.extend_from_slice(&from.0);
            out.push(kind_tag(kind));
            out.extend_from_slice(&generation.to_le_bytes());
            out.extend_from_slice(&(frame_len as u32).to_le_bytes());
            out.extend_from_slice(&frame);
            if out.len() > MAX_PORT_MSG_BYTES {
                return Err((generation, frame_len));
            }
            Ok((out, Some((generation, frame_len))))
        }
    }
}

pub(crate) fn post_rpc_result(port_ref: &AtomicI64, req_id: u64, code: i32, payload: &[u8]) {
    let port = port_ref.load(Ordering::Acquire);
    if port <= 0 {
        return;
    }
    let mut out = Vec::with_capacity(1 + 8 + 4 + 4 + payload.len());
    out.push(EVT_RPC_RESULT);
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    let _ = dart_dl::post_bytes_to_port(port, &out);
}

pub(crate) fn validate_credit_bounds(frames: usize, bytes: usize) -> Result<(usize, usize), i32> {
    if frames == 0 || frames > MAX_CREDIT_FRAMES_LIMIT {
        set_last_error(format!(
            "max_credit_frames must be 1..={MAX_CREDIT_FRAMES_LIMIT}, got {frames}"
        ));
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    if bytes < MAX_FRAME_BYTES {
        set_last_error(format!(
            "max_credit_bytes must be >= {MAX_FRAME_BYTES}, got {bytes}"
        ));
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    Ok((frames, bytes))
}

/// Copy the last error message into `out_buf` (NUL-terminated), returning its
/// byte length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_last_error(out_buf: *mut c_char, max_len: usize) -> i32 {
    if out_buf.is_null() || max_len == 0 {
        return 0;
    }
    LAST_ERROR.with(|slot| {
        let msg = slot.borrow();
        let copy_len = msg.len().min(max_len - 1);
        // SAFETY: `out_buf` has at least `max_len` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(msg.as_ptr(), out_buf as *mut u8, copy_len);
            *out_buf.add(copy_len) = 0;
        }
        copy_len as i32
    })
}

/// Free a buffer allocated by Rust FFI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_buffer_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Allocated via `Box::into_raw(boxed_slice)`.
            let _ = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        }));
    }
}

/// Initialize the Dart dynamic-linking API (`NativeApi.initializeApiDLData`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_init_dart_api_dl(data: *mut c_void) -> i32 {
    ffi_guard("mesh_chat_p2p_init_dart_api_dl", || {
        // SAFETY: Caller passes `NativeApi.initializeApiDLData`.
        let rc = unsafe { dart_dl::init_dart_api_dl(data) };
        if rc == 0 {
            MESH_P2P_OK
        } else {
            set_last_error("failed to initialize Dart_InitializeApiDL");
            MESH_P2P_ERR_INTERNAL
        }
    })
}

/// Create a [`LanTransportHandle`] backed by an Ed25519 device signing seed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_create(
    seed_ptr: *const u8,
    seed_len: usize,
    bind_addr_ptr: *const u8,
    bind_addr_len: usize,
    max_credit_frames: usize,
    max_credit_bytes: usize,
    out_handle: *mut *mut LanTransportHandle,
) -> i32 {
    ffi_guard("mesh_chat_p2p_lan_create", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        let (frames_cap, bytes_cap) =
            match validate_credit_bounds(max_credit_frames, max_credit_bytes) {
                Ok(v) => v,
                Err(code) => return code,
            };
        // SAFETY: Validate 32-byte seed.
        let mut seed = match unsafe { read_fixed_32(seed_ptr, seed_len, "seed") } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: Validate bind address UTF-8 string.
        let addr_bytes = match unsafe { read_bytes(bind_addr_ptr, bind_addr_len, MAX_ADDR_BYTES) } {
            Ok(b) => b,
            Err(code) => {
                seed.zeroize();
                return code;
            }
        };
        let addr_str = match std::str::from_utf8(addr_bytes) {
            Ok(s) => s,
            Err(e) => {
                seed.zeroize();
                set_last_error(format!("invalid UTF-8 bind_addr: {e}"));
                return MESH_P2P_ERR_INVALID_ARG;
            }
        };
        let bind_addr: SocketAddr = match addr_str.parse() {
            Ok(a) => a,
            Err(e) => {
                seed.zeroize();
                set_last_error(format!("invalid SocketAddr '{addr_str}': {e}"));
                return MESH_P2P_ERR_INVALID_ARG;
            }
        };
        let runtime = match Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                seed.zeroize();
                set_last_error(format!("failed to create tokio runtime: {e}"));
                return MESH_P2P_ERR_INTERNAL;
            }
        };

        let auth = Arc::new(Ed25519Authenticator::from_seed(seed));
        seed.zeroize();
        let peer_id = auth.peer_id();
        let credits = Arc::new(CreditGate::new(frames_cap, bytes_cap));
        let carrier = Arc::new(Mutex::new(CarrierCache::default()));
        let commit_peers = Arc::new(Mutex::new(HashMap::new()));
        let commit_responder = Arc::new(CarrierCommitResponder {
            cache: Arc::clone(&carrier),
            allowed_peers_by_group: Arc::clone(&commit_peers),
        });
        let transport = Arc::new(LanTransport::new_with_responders(
            auth,
            Arc::clone(&credits),
            None,
            Some(commit_responder),
            bind_addr,
        ));
        let dart_port = Arc::new(AtomicI64::new(0));

        let mut events_rx = transport.peer_events();
        let port_ref = Arc::clone(&dart_port);
        let credits_ref = Arc::clone(&credits);
        let forwarder = runtime.spawn(async move {
            loop {
                match events_rx.recv().await {
                    Ok(evt) => {
                        let port = port_ref.load(Ordering::Acquire);
                        let (encoded, frame_credit) = match encode_event(evt) {
                            Ok(v) => v,
                            Err((generation, frame_len)) => {
                                credits_ref.grant_credits(generation, 1, frame_len);
                                continue;
                            }
                        };
                        if port <= 0 || !dart_dl::post_bytes_to_port(port, &encoded) {
                            if let Some((generation, frame_len)) = frame_credit {
                                credits_ref.grant_credits(generation, 1, frame_len);
                            }
                            if port > 0 {
                                let _ = port_ref.compare_exchange(
                                    port,
                                    0,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                );
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        let boxed = Box::new(LanTransportHandle {
            inner: Some(LanHandleInner {
                runtime,
                transport,
                credits,
                carrier,
                commit_peers,
                peer_id,
                dart_port,
                forwarder: Some(forwarder),
            }),
            poisoned: false,
        });
        // SAFETY: `out_handle` checked non-null above.
        unsafe {
            *out_handle = Box::into_raw(boxed);
        }
        MESH_P2P_OK
    })
}

/// Write the 32-byte [`PeerId`] into `out_pk_32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_peer_id(
    handle: *mut LanTransportHandle,
    out_pk_32: *mut u8,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_peer_id", handle, || {
        if out_pk_32.is_null() {
            set_last_error("null out_pk_32");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        match with_lan_mut(handle, |inner| {
            // SAFETY: `out_pk_32` has 32 bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(inner.peer_id.0.as_ptr(), out_pk_32, 32);
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Register a Dart `ReceivePort.sendPort.nativePort` and generation ID.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_register_port(
    handle: *mut LanTransportHandle,
    dart_port: i64,
    generation: u64,
) -> i32 {
    ffi_guard_lan(
        "mesh_chat_p2p_lan_register_port",
        handle,
        || match with_lan_mut(handle, |inner| {
            inner.credits.register_generation(generation).map_err(|e| {
                set_last_error(e.to_string());
                map_transport_error(&e)
            })?;
            inner.dart_port.store(dart_port, Ordering::Release);
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        },
    )
}

/// Grant `frames` and `bytes` credits back to `generation`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_grant_credits(
    handle: *mut LanTransportHandle,
    generation: u64,
    frames: usize,
    bytes: usize,
    out_applied: *mut u8,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_grant_credits", handle, || {
        match with_lan_mut(handle, |inner| {
            let applied = inner.credits.grant_credits(generation, frames, bytes);
            if !out_applied.is_null() {
                // SAFETY: `out_applied` checked non-null.
                unsafe {
                    *out_applied = if applied { 1 } else { 0 };
                }
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Start listening and mDNS discovery on the LAN transport.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_start(handle: *mut LanTransportHandle) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_start", handle, || {
        match with_lan_mut(handle, |inner| {
            let info = PeerEndpointInfo {
                peer_id: inner.peer_id,
                display_name: None,
                lan_addrs: vec![],
            };
            inner
                .runtime
                .block_on(inner.transport.start(info))
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Return the bound local `SocketAddr` UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_local_addr(
    handle: *mut LanTransportHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_local_addr", handle, || {
        match with_lan_mut(handle, |inner| {
            let addr = inner
                .runtime
                .block_on(inner.transport.local_addr())
                .ok_or_else(|| {
                    set_last_error("LanTransport is not started");
                    MESH_P2P_ERR_PROTOCOL
                })?;
            // SAFETY: Write owned UTF-8 address string.
            unsafe { write_owned_bytes(addr.to_string().into_bytes(), out_buf, out_len) }
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Asynchronously connect to a remote LAN peer and post `EVT_RPC_RESULT` with
/// the 32-byte authenticated [`PeerId`] to the registered Dart port.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_connect_async(
    handle: *mut LanTransportHandle,
    req_id: u64,
    addr_ptr: *const u8,
    addr_len: usize,
    expected_peer_ptr: *const u8,
    expected_peer_len: usize,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_connect_async", handle, || {
        // SAFETY: Validate address string.
        let addr_bytes = match unsafe { read_bytes(addr_ptr, addr_len, MAX_ADDR_BYTES) } {
            Ok(b) => b,
            Err(code) => return code,
        };
        let addr_str = match std::str::from_utf8(addr_bytes) {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("invalid UTF-8 addr: {e}"));
                return MESH_P2P_ERR_INVALID_ARG;
            }
        };
        let addr: SocketAddr = match addr_str.parse() {
            Ok(a) => a,
            Err(e) => {
                set_last_error(format!("invalid SocketAddr '{addr_str}': {e}"));
                return MESH_P2P_ERR_INVALID_ARG;
            }
        };
        let expected_peer = if expected_peer_len == 0 {
            None
        } else {
            // SAFETY: Validate 32-byte expected_peer_id.
            match unsafe { read_fixed_32(expected_peer_ptr, expected_peer_len, "expected_peer") } {
                Ok(pk) => Some(PeerId(pk)),
                Err(code) => return code,
            }
        };

        match with_lan_mut(handle, |inner| {
            let transport = Arc::clone(&inner.transport);
            let port_ref = Arc::clone(&inner.dart_port);
            inner.runtime.spawn(async move {
                match transport.connect(addr, expected_peer).await {
                    Ok(peer) => post_rpc_result(&port_ref, req_id, MESH_P2P_OK, &peer.0),
                    Err(e) => {
                        let code = map_transport_error(&e);
                        post_rpc_result(&port_ref, req_id, code, e.to_string().as_bytes());
                    }
                }
            });
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Asynchronously send an encrypted frame to `peer_ptr` (32 bytes) and post
/// `EVT_RPC_RESULT` to the registered Dart port.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_send_frame_async(
    handle: *mut LanTransportHandle,
    req_id: u64,
    peer_ptr: *const u8,
    peer_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_send_frame_async", handle, || {
        // SAFETY: Validate 32-byte peer ID.
        let peer_pk = match unsafe { read_fixed_32(peer_ptr, peer_len, "peer_id") } {
            Ok(pk) => PeerId(pk),
            Err(code) => return code,
        };
        // SAFETY: Validate frame length <= MAX_FRAME_BYTES.
        let frame_slice = match unsafe { read_bytes(frame_ptr, frame_len, MAX_FRAME_BYTES) } {
            Ok(b) => b,
            Err(code) => return code,
        };
        let frame = Bytes::copy_from_slice(frame_slice);
        match with_lan_mut(handle, |inner| {
            let transport = Arc::clone(&inner.transport);
            let port_ref = Arc::clone(&inner.dart_port);
            inner.runtime.spawn(async move {
                match transport.send_frame(&peer_pk, frame).await {
                    Ok(()) => post_rpc_result(&port_ref, req_id, MESH_P2P_OK, &[]),
                    Err(e) => {
                        let code = map_transport_error(&e);
                        post_rpc_result(&port_ref, req_id, code, e.to_string().as_bytes());
                    }
                }
            });
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Shut down the LAN transport, stopping listeners, sessions, and mDNS.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_shutdown(handle: *mut LanTransportHandle) -> i32 {
    ffi_guard_lan(
        "mesh_chat_p2p_lan_shutdown",
        handle,
        || match with_lan_mut(handle, |inner| {
            inner.dart_port.store(0, Ordering::Release);
            inner.runtime.block_on(inner.transport.shutdown());
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        },
    )
}

/// Free a [`LanTransportHandle`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_free(handle: *mut LanTransportHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller transfers ownership back to Rust.
            let mut boxed = unsafe { Box::from_raw(handle) };
            if let Some(mut inner) = boxed.inner.take() {
                inner.dart_port.store(0, Ordering::Release);
                if let Some(fwd) = inner.forwarder.take() {
                    fwd.abort();
                }
                inner.runtime.block_on(inner.transport.shutdown());
            }
        }));
    }
}

/// Configure the authorized peer IDs allowed to fetch cached commits for `group_id` over LAN.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_set_group_commit_peers(
    handle: *mut LanTransportHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    peer_pks_ptr: *const u8,
    peer_count: usize,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_set_group_commit_peers", handle, || {
        // SAFETY: Validate group_id and peer list.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let peers = match unsafe { read_peer_list_32(peer_pks_ptr, peer_count) } {
            Ok(p) => p,
            Err(code) => return code,
        };
        match with_lan_mut(handle, |inner| {
            update_group_commit_peers(&inner.commit_peers, group_id, peers)
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Cache an MLS `Commit` handshake frame on the LAN transport's built-in commit responder.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_cache_commit(
    handle: *mut LanTransportHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    epoch: u64,
    commit_ptr: *const u8,
    commit_len: usize,
    now: u64,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_cache_commit", handle, || {
        // SAFETY: Validate group_id and commit lengths.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let commit_bytes = match unsafe { read_bytes(commit_ptr, commit_len, MAX_FRAME_BYTES) } {
            Ok(b) if !b.is_empty() => Bytes::copy_from_slice(b),
            Ok(_) => {
                set_last_error("commit_bytes cannot be empty");
                return MESH_P2P_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        match with_lan_mut(handle, |inner| {
            let mut guard = inner.carrier.lock().map_err(|_| {
                set_last_error("carrier cache mutex poisoned");
                MESH_P2P_ERR_INTERNAL
            })?;
            guard
                .cache_commit(group_id, epoch, commit_bytes, now)
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Asynchronously fetch missed MLS `Commit` frames from `peer` over LAN,
/// posting `EVT_RPC_RESULT` with the encoded `CommitFetchResponse` payload.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_lan_fetch_commits_async(
    handle: *mut LanTransportHandle,
    req_id: u64,
    peer_ptr: *const u8,
    peer_len: usize,
    group_id_ptr: *const u8,
    group_id_len: usize,
    from_epoch: u64,
) -> i32 {
    ffi_guard_lan("mesh_chat_p2p_lan_fetch_commits_async", handle, || {
        // SAFETY: Validate 32-byte peer ID and group_id.
        let peer_pk = match unsafe { read_fixed_32(peer_ptr, peer_len, "peer_id") } {
            Ok(pk) => PeerId(pk),
            Err(code) => return code,
        };
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let req = CommitFetchRequest {
            group_id,
            from_epoch,
        };
        match with_lan_mut(handle, |inner| {
            let transport = Arc::clone(&inner.transport);
            let port_ref = Arc::clone(&inner.dart_port);
            inner.runtime.spawn(async move {
                match transport.fetch_commits(&peer_pk, req).await {
                    Ok(resp) => match encode_commit_fetch_resp(&resp) {
                        Ok(bytes) => post_rpc_result(&port_ref, req_id, MESH_P2P_OK, &bytes),
                        Err(e) => {
                            let code = map_transport_error(&e);
                            post_rpc_result(&port_ref, req_id, code, e.to_string().as_bytes());
                        }
                    },
                    Err(e) => {
                        let code = map_transport_error(&e);
                        post_rpc_result(&port_ref, req_id, code, e.to_string().as_bytes());
                    }
                }
            });
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

/// Validate a BLE small-frame payload against the 512-byte ceiling.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_validate_ble_frame(
    frame_ptr: *const u8,
    frame_len: usize,
) -> i32 {
    ffi_guard("mesh_chat_p2p_validate_ble_frame", || {
        if frame_len > MAX_FRAME_BYTES {
            set_last_error(format!(
                "BLE frame length {frame_len} exceeds max {MAX_FRAME_BYTES}"
            ));
            return MESH_P2P_ERR_TOO_LARGE;
        }
        // SAFETY: `frame_len` bounded above.
        let frame = match unsafe { read_bytes(frame_ptr, frame_len, MAX_FRAME_BYTES) } {
            Ok(b) => b,
            Err(code) => return code,
        };
        match validate_ble_frame(frame) {
            Ok(()) => MESH_P2P_OK,
            Err(e) => {
                set_last_error(e.to_string());
                map_transport_error(&e)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_credit_bounds_rejects_zero_and_oversized_counts() {
        assert!(validate_credit_bounds(0, MAX_FRAME_BYTES).is_err());
        assert!(validate_credit_bounds(MAX_CREDIT_FRAMES_LIMIT + 1, MAX_FRAME_BYTES).is_err());
        assert!(validate_credit_bounds(1, MAX_FRAME_BYTES - 1).is_err());
        assert_eq!(
            validate_credit_bounds(1, MAX_FRAME_BYTES).unwrap(),
            (1, MAX_FRAME_BYTES)
        );
    }

    #[test]
    fn encode_event_handles_frame_and_oversize_refund() {
        let evt = PeerEvent::FrameReceived {
            from: PeerId([7u8; 32]),
            kind: TransportKind::Lan,
            generation: 3,
            frame: Bytes::from_static(b"abc"),
        };
        let (bytes, credit) = encode_event(evt).unwrap();
        assert_eq!(bytes[0], EVT_FRAME_RECEIVED);
        assert_eq!(credit, Some((3, 3)));

        let oversize = PeerEvent::FrameReceived {
            from: PeerId([7u8; 32]),
            kind: TransportKind::Lan,
            generation: 4,
            frame: Bytes::from(vec![0u8; MAX_PORT_MSG_BYTES + 1]),
        };
        assert_eq!(encode_event(oversize), Err((4, MAX_PORT_MSG_BYTES + 1)));
    }

    #[test]
    fn ble_validator_ffi_enforces_512_byte_ceiling() {
        let ok = [1u8; 512];
        // SAFETY: valid slice.
        assert_eq!(
            unsafe { mesh_chat_p2p_validate_ble_frame(ok.as_ptr(), ok.len()) },
            MESH_P2P_OK
        );
        let too_big = [1u8; 513];
        // SAFETY: valid slice.
        assert_eq!(
            unsafe { mesh_chat_p2p_validate_ble_frame(too_big.as_ptr(), too_big.len()) },
            MESH_P2P_ERR_TOO_LARGE
        );
    }
}
