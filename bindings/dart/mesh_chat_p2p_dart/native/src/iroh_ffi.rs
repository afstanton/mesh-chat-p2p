use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use iroh::EndpointAddr;
use mesh_chat_p2p::limits::{CARRIER_MAX_GROUP_ID_BYTES, MAX_FRAME_BYTES, MESH_CHAT_IROH_ALPN};
use mesh_chat_p2p::wire::encode_commit_fetch_resp;
use mesh_chat_p2p::{
    CarrierCache, CommitFetchRequest, CreditGate, Ed25519Authenticator, FrameAuthenticator,
    IrohConfig, IrohRelayConfig, IrohTransport, MeshTransport, PeerEndpointInfo, PeerId,
};
use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use crate::dart_dl;
use crate::{
    CarrierCommitResponder, MESH_P2P_ERR_INTERNAL, MESH_P2P_ERR_INVALID_ARG, MESH_P2P_ERR_PANIC,
    MESH_P2P_ERR_POISONED, MESH_P2P_OK, encode_event, extract_panic_message, map_transport_error,
    post_rpc_result, read_bytes, read_fixed_32, read_peer_list_32, set_last_error,
    update_group_commit_peers, validate_credit_bounds, write_owned_bytes,
};

const MAX_JSON_BYTES: usize = 64 * 1024;

struct IrohHandleInner {
    runtime: Runtime,
    transport: Arc<IrohTransport>,
    credits: Arc<CreditGate>,
    carrier: Arc<Mutex<CarrierCache>>,
    commit_peers: Arc<Mutex<HashMap<Vec<u8>, HashSet<PeerId>>>>,
    peer_id: PeerId,
    dart_port: Arc<AtomicI64>,
    forwarder: Option<JoinHandle<()>>,
}

pub struct IrohTransportHandle {
    inner: Option<IrohHandleInner>,
    poisoned: bool,
}

fn ffi_guard_iroh(op_name: &str, handle: *mut IrohTransportHandle, f: impl FnOnce() -> i32) -> i32 {
    crate::clear_last_error();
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

fn with_iroh_mut<T>(
    handle: *mut IrohTransportHandle,
    f: impl FnOnce(&mut IrohHandleInner) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null IrohTransportHandle");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("IrohTransportHandle is poisoned after an earlier native panic");
        return Err(MESH_P2P_ERR_POISONED);
    }
    let Some(ref mut inner) = wrapper.inner else {
        set_last_error("IrohTransportHandle has been freed");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    };
    f(inner)
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_create(
    seed_ptr: *const u8,
    seed_len: usize,
    secret_key_ptr: *const u8,
    secret_key_len: usize,
    relay_mode: u8,
    custom_relays_json_ptr: *const u8,
    custom_relays_json_len: usize,
    enable_discovery: u8,
    max_credit_frames: usize,
    max_credit_bytes: usize,
    out_handle: *mut *mut IrohTransportHandle,
) -> i32 {
    crate::ffi_guard("mesh_chat_p2p_iroh_create", || {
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
        let mut secret_key = if secret_key_len == 0 {
            None
        } else {
            // SAFETY: Validate 32-byte endpoint secret key.
            match unsafe { read_fixed_32(secret_key_ptr, secret_key_len, "secret_key") } {
                Ok(k) => Some(k),
                Err(code) => {
                    seed.zeroize();
                    return code;
                }
            }
        };

        let relay = match relay_mode {
            0 => IrohRelayConfig::Default,
            1 => {
                // SAFETY: Validate custom relay JSON bytes.
                let json_bytes = match unsafe {
                    read_bytes(
                        custom_relays_json_ptr,
                        custom_relays_json_len,
                        MAX_JSON_BYTES,
                    )
                } {
                    Ok(b) => b,
                    Err(code) => {
                        seed.zeroize();
                        if let Some(ref mut k) = secret_key {
                            k.zeroize();
                        }
                        return code;
                    }
                };
                let urls: Vec<String> = match serde_json::from_slice(json_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        seed.zeroize();
                        if let Some(ref mut k) = secret_key {
                            k.zeroize();
                        }
                        set_last_error(format!("invalid custom_relays JSON: {e}"));
                        return MESH_P2P_ERR_INVALID_ARG;
                    }
                };
                IrohRelayConfig::Custom(urls)
            }
            2 => IrohRelayConfig::Disabled,
            other => {
                seed.zeroize();
                if let Some(ref mut k) = secret_key {
                    k.zeroize();
                }
                set_last_error(format!("invalid relay_mode: {other}"));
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
                if let Some(ref mut k) = secret_key {
                    k.zeroize();
                }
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
        let config = IrohConfig {
            secret_key,
            relay,
            enable_discovery: enable_discovery != 0,
            alpn: MESH_CHAT_IROH_ALPN.to_vec(),
        };
        if let Some(ref mut k) = secret_key {
            k.zeroize();
        }
        let transport = Arc::new(IrohTransport::new(
            config,
            auth,
            Arc::clone(&credits),
            None,
            Some(commit_responder),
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

        let boxed = Box::new(IrohTransportHandle {
            inner: Some(IrohHandleInner {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_peer_id(
    handle: *mut IrohTransportHandle,
    out_pk_32: *mut u8,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_peer_id", handle, || {
        if out_pk_32.is_null() {
            set_last_error("null out_pk_32");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        match with_iroh_mut(handle, |inner| {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_endpoint_id_hex(
    handle: *mut IrohTransportHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_endpoint_id_hex", handle, || {
        match with_iroh_mut(handle, |inner| {
            let ep_id = inner
                .runtime
                .block_on(inner.transport.endpoint_id())
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })?;
            // SAFETY: `out_buf` and `out_len` validated inside `write_owned_bytes`.
            unsafe { write_owned_bytes(ep_id.to_string().into_bytes(), out_buf, out_len) }
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_endpoint_addr_json(
    handle: *mut IrohTransportHandle,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_endpoint_addr_json", handle, || {
        match with_iroh_mut(handle, |inner| {
            let addr = inner
                .runtime
                .block_on(inner.transport.endpoint_addr())
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })?;
            let json = serde_json::to_vec(&addr).map_err(|e| {
                set_last_error(e.to_string());
                MESH_P2P_ERR_INTERNAL
            })?;
            // SAFETY: `out_buf` and `out_len` validated inside `write_owned_bytes`.
            unsafe { write_owned_bytes(json, out_buf, out_len) }
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_register_port(
    handle: *mut IrohTransportHandle,
    dart_port: i64,
    generation: u64,
) -> i32 {
    ffi_guard_iroh(
        "mesh_chat_p2p_iroh_register_port",
        handle,
        || match with_iroh_mut(handle, |inner| {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_grant_credits(
    handle: *mut IrohTransportHandle,
    generation: u64,
    frames: usize,
    bytes: usize,
    out_applied: *mut u8,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_grant_credits", handle, || {
        match with_iroh_mut(handle, |inner| {
            let applied = inner.credits.grant_credits(generation, frames, bytes);
            if !out_applied.is_null() {
                // SAFETY: `out_applied` checked non-null.
                unsafe {
                    *out_applied = u8::from(applied);
                }
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_start_async(
    handle: *mut IrohTransportHandle,
    req_id: u64,
) -> i32 {
    ffi_guard_iroh(
        "mesh_chat_p2p_iroh_start_async",
        handle,
        || match with_iroh_mut(handle, |inner| {
            let transport = Arc::clone(&inner.transport);
            let port_ref = Arc::clone(&inner.dart_port);
            let peer_id = inner.peer_id;
            inner.runtime.spawn(async move {
                let info = PeerEndpointInfo {
                    peer_id,
                    display_name: None,
                    lan_addrs: vec![],
                };
                match transport.start(info).await {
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
        },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_connect_async(
    handle: *mut IrohTransportHandle,
    req_id: u64,
    addr_json_ptr: *const u8,
    addr_json_len: usize,
    expected_peer_id_ptr: *const u8,
    expected_peer_id_len: usize,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_connect_async", handle, || {
        // SAFETY: Validate EndpointAddr JSON bytes.
        let addr_bytes = match unsafe { read_bytes(addr_json_ptr, addr_json_len, MAX_JSON_BYTES) } {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                set_last_error("addr_json cannot be empty");
                return MESH_P2P_ERR_INVALID_ARG;
            }
            Err(code) => return code,
        };
        let addr: EndpointAddr = match serde_json::from_slice(addr_bytes) {
            Ok(a) => a,
            Err(e) => {
                set_last_error(format!("invalid EndpointAddr JSON: {e}"));
                return MESH_P2P_ERR_INVALID_ARG;
            }
        };
        let expected_peer = if expected_peer_id_len == 0 {
            None
        } else {
            // SAFETY: Validate 32-byte expected_peer_id.
            match unsafe {
                read_fixed_32(
                    expected_peer_id_ptr,
                    expected_peer_id_len,
                    "expected_peer_id",
                )
            } {
                Ok(pk) => Some(PeerId(pk)),
                Err(code) => return code,
            }
        };
        match with_iroh_mut(handle, |inner| {
            let transport = Arc::clone(&inner.transport);
            let port_ref = Arc::clone(&inner.dart_port);
            inner.runtime.spawn(async move {
                match transport.connect_peer(addr, expected_peer).await {
                    Ok(peer_id) => post_rpc_result(&port_ref, req_id, MESH_P2P_OK, &peer_id.0),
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_send_frame_async(
    handle: *mut IrohTransportHandle,
    req_id: u64,
    peer_ptr: *const u8,
    peer_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_send_frame_async", handle, || {
        // SAFETY: Validate 32-byte peer ID and frame bytes.
        let peer_pk = match unsafe { read_fixed_32(peer_ptr, peer_len, "peer_id") } {
            Ok(pk) => PeerId(pk),
            Err(code) => return code,
        };
        let frame_slice = match unsafe { read_bytes(frame_ptr, frame_len, MAX_FRAME_BYTES) } {
            Ok(b) => b,
            Err(code) => return code,
        };
        let frame = Bytes::copy_from_slice(frame_slice);
        match with_iroh_mut(handle, |inner| {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_set_group_commit_peers(
    handle: *mut IrohTransportHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    peer_pks_ptr: *const u8,
    peer_count: usize,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_set_group_commit_peers", handle, || {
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
        match with_iroh_mut(handle, |inner| {
            update_group_commit_peers(&inner.commit_peers, group_id, peers)
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_cache_commit(
    handle: *mut IrohTransportHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    epoch: u64,
    commit_ptr: *const u8,
    commit_len: usize,
    now: u64,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_cache_commit", handle, || {
        // SAFETY: Validate group_id and commit bytes.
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
        match with_iroh_mut(handle, |inner| {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_fetch_commits_async(
    handle: *mut IrohTransportHandle,
    req_id: u64,
    peer_ptr: *const u8,
    peer_len: usize,
    group_id_ptr: *const u8,
    group_id_len: usize,
    from_epoch: u64,
) -> i32 {
    ffi_guard_iroh("mesh_chat_p2p_iroh_fetch_commits_async", handle, || {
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
        match with_iroh_mut(handle, |inner| {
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_iroh_free(handle: *mut IrohTransportHandle) {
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
