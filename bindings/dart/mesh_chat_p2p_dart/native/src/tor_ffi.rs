use zeroize::Zeroize;

use crate::{MESH_P2P_ERR_INVALID_ARG, MESH_P2P_OK, read_fixed_32, set_last_error};

/// Pure BLAKE3 Tor seed derivation (no `arti`/`tor` feature dependency; available on all targets).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_derive_tor_seed(
    master_seed_ptr: *const u8,
    master_seed_len: usize,
    out_seed32: *mut u8,
) -> i32 {
    crate::ffi_guard("mesh_chat_p2p_derive_tor_seed", || {
        if out_seed32.is_null() {
            set_last_error("null out_seed32");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        // SAFETY: `read_fixed_32` validates pointer and 32-byte length.
        let mut master_seed =
            match unsafe { read_fixed_32(master_seed_ptr, master_seed_len, "master_seed") } {
                Ok(seed) => seed,
                Err(code) => return code,
            };
        let mut derived = mesh_chat_p2p::derive_tor_seed(&master_seed);
        // SAFETY: `out_seed32` checked non-null above and caller provides 32 bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(derived.as_ptr(), out_seed32, 32);
        }
        master_seed.zeroize();
        derived.zeroize();
        MESH_P2P_OK
    })
}

#[cfg(not(target_os = "ios"))]
mod imp {
    use std::collections::{HashMap, HashSet};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use mesh_chat_p2p::limits::{CARRIER_MAX_GROUP_ID_BYTES, MAX_FRAME_BYTES};
    use mesh_chat_p2p::wire::encode_commit_fetch_resp;
    use mesh_chat_p2p::{
        CarrierCache, CommitFetchRequest, CreditGate, Ed25519Authenticator, FrameAuthenticator,
        MeshTransport, PeerEndpointInfo, PeerId, TorConfig, TorTransport, parse_onion_addr,
    };
    use tokio::runtime::{Builder, Runtime};
    use tokio::task::JoinHandle;
    use zeroize::Zeroize;

    use crate::dart_dl;
    use crate::{
        CarrierCommitResponder, MESH_P2P_ERR_INTERNAL, MESH_P2P_ERR_INVALID_ARG,
        MESH_P2P_ERR_PANIC, MESH_P2P_ERR_POISONED, MESH_P2P_OK, encode_event,
        extract_panic_message, map_transport_error, post_rpc_result, read_bytes, read_fixed_32,
        read_peer_list_32, set_last_error, update_group_commit_peers, validate_credit_bounds,
        write_owned_bytes,
    };

    const MAX_STR_BYTES: usize = 4096;

    struct TorHandleInner {
        runtime: Runtime,
        transport: Arc<TorTransport>,
        credits: Arc<CreditGate>,
        carrier: Arc<Mutex<CarrierCache>>,
        commit_peers: Arc<Mutex<HashMap<Vec<u8>, HashSet<PeerId>>>>,
        local_onion_addr: Arc<Mutex<Option<String>>>,
        peer_id: PeerId,
        dart_port: Arc<AtomicI64>,
        forwarder: Option<JoinHandle<()>>,
    }

    pub struct TorTransportHandle {
        inner: Option<TorHandleInner>,
        poisoned: bool,
    }

    fn ffi_guard_tor(
        op_name: &str,
        handle: *mut TorTransportHandle,
        f: impl FnOnce() -> i32,
    ) -> i32 {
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

    fn with_tor_mut<T>(
        handle: *mut TorTransportHandle,
        f: impl FnOnce(&mut TorHandleInner) -> Result<T, i32>,
    ) -> Result<T, i32> {
        if handle.is_null() {
            set_last_error("null TorTransportHandle");
            return Err(MESH_P2P_ERR_INVALID_ARG);
        }
        // SAFETY: Caller passes an opaque handle on the owning isolate.
        let wrapper = unsafe { &mut *handle };
        if wrapper.poisoned {
            set_last_error("TorTransportHandle is poisoned after an earlier native panic");
            return Err(MESH_P2P_ERR_POISONED);
        }
        let Some(ref mut inner) = wrapper.inner else {
            set_last_error("TorTransportHandle has been freed");
            return Err(MESH_P2P_ERR_INVALID_ARG);
        };
        f(inner)
    }

    fn read_utf8(ptr: *const u8, len: usize, label: &str) -> Result<String, i32> {
        // SAFETY: `read_bytes` validates pointer and length ceiling.
        let slice = unsafe { read_bytes(ptr, len, MAX_STR_BYTES) }?;
        std::str::from_utf8(slice).map(str::to_string).map_err(|_| {
            set_last_error(format!("{label} is not valid UTF-8"));
            MESH_P2P_ERR_INVALID_ARG
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_parse_onion_addr(
        addr_ptr: *const u8,
        addr_len: usize,
        out_host_buf: *mut *mut u8,
        out_host_len: *mut usize,
        out_port: *mut u16,
    ) -> i32 {
        crate::ffi_guard("mesh_chat_p2p_tor_parse_onion_addr", || {
            if out_port.is_null() {
                set_last_error("null out_port");
                return MESH_P2P_ERR_INVALID_ARG;
            }
            let addr = match read_utf8(addr_ptr, addr_len, "onion_addr") {
                Ok(s) => s,
                Err(code) => return code,
            };
            let (host, port) = match parse_onion_addr(&addr) {
                Ok(v) => v,
                Err(e) => {
                    set_last_error(e.to_string());
                    return map_transport_error(&e);
                }
            };
            // SAFETY: `out_host_buf` and `out_host_len` validated in `write_owned_bytes`.
            if let Err(code) =
                unsafe { write_owned_bytes(host.into_bytes(), out_host_buf, out_host_len) }
            {
                return code;
            }
            // SAFETY: `out_port` checked non-null above.
            unsafe {
                *out_port = port;
            }
            MESH_P2P_OK
        })
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_create(
        seed_ptr: *const u8,
        seed_len: usize,
        state_dir_ptr: *const u8,
        state_dir_len: usize,
        cache_dir_ptr: *const u8,
        cache_dir_len: usize,
        onion_port: u16,
        hs_nickname_ptr: *const u8,
        hs_nickname_len: usize,
        connect_timeout_secs: u64,
        max_credit_frames: usize,
        max_credit_bytes: usize,
        out_handle: *mut *mut TorTransportHandle,
    ) -> i32 {
        crate::ffi_guard("mesh_chat_p2p_tor_create", || {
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
            let state_dir = match read_utf8(state_dir_ptr, state_dir_len, "state_dir") {
                Ok(s) => s,
                Err(code) => {
                    seed.zeroize();
                    return code;
                }
            };
            let cache_dir = match read_utf8(cache_dir_ptr, cache_dir_len, "cache_dir") {
                Ok(s) => s,
                Err(code) => {
                    seed.zeroize();
                    return code;
                }
            };
            let hs_nickname = match read_utf8(hs_nickname_ptr, hs_nickname_len, "hs_nickname") {
                Ok(s) => s,
                Err(code) => {
                    seed.zeroize();
                    return code;
                }
            };

            let mut config = TorConfig::new(state_dir, cache_dir);
            config.onion_port = onion_port;
            config.hs_nickname = hs_nickname;
            config.connect_timeout = Duration::from_secs(connect_timeout_secs);
            if let Err(e) = config.validate() {
                seed.zeroize();
                set_last_error(e.to_string());
                return map_transport_error(&e);
            }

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
            let credits = CreditGate::new(frames_cap, bytes_cap);
            let carrier = Arc::new(Mutex::new(CarrierCache::default()));
            let commit_peers = Arc::new(Mutex::new(HashMap::new()));
            let commit_responder = Arc::new(CarrierCommitResponder {
                cache: Arc::clone(&carrier),
                allowed_peers_by_group: Arc::clone(&commit_peers),
            });
            let transport = Arc::new(TorTransport::with_responders(
                config,
                auth,
                credits,
                None,
                Some(commit_responder),
            ));
            let credits_arc = transport.credits();
            let dart_port = Arc::new(AtomicI64::new(0));

            let mut events_rx = transport.peer_events();
            let port_ref = Arc::clone(&dart_port);
            let credits_ref = Arc::clone(&credits_arc);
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

            let boxed = Box::new(TorTransportHandle {
                inner: Some(TorHandleInner {
                    runtime,
                    transport,
                    credits: credits_arc,
                    carrier,
                    commit_peers,
                    local_onion_addr: Arc::new(Mutex::new(None)),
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_peer_id(
        handle: *mut TorTransportHandle,
        out_pk_32: *mut u8,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_peer_id", handle, || {
            if out_pk_32.is_null() {
                set_last_error("null out_pk_32");
                return MESH_P2P_ERR_INVALID_ARG;
            }
            match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_local_onion_addr(
        handle: *mut TorTransportHandle,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_local_onion_addr", handle, || {
            match with_tor_mut(handle, |inner| {
                let addr = inner
                    .local_onion_addr
                    .lock()
                    .map_err(|_| {
                        set_last_error("local_onion_addr mutex poisoned");
                        MESH_P2P_ERR_INTERNAL
                    })?
                    .clone()
                    .unwrap_or_default();
                // SAFETY: `out_buf` and `out_len` validated inside `write_owned_bytes`.
                unsafe { write_owned_bytes(addr.into_bytes(), out_buf, out_len) }
            }) {
                Ok(()) => MESH_P2P_OK,
                Err(code) => code,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_register_port(
        handle: *mut TorTransportHandle,
        dart_port: i64,
        generation: u64,
    ) -> i32 {
        ffi_guard_tor(
            "mesh_chat_p2p_tor_register_port",
            handle,
            || match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_grant_credits(
        handle: *mut TorTransportHandle,
        generation: u64,
        frames: usize,
        bytes: usize,
        out_applied: *mut u8,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_grant_credits", handle, || {
            match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_start_async(
        handle: *mut TorTransportHandle,
        req_id: u64,
    ) -> i32 {
        ffi_guard_tor(
            "mesh_chat_p2p_tor_start_async",
            handle,
            || match with_tor_mut(handle, |inner| {
                let transport = Arc::clone(&inner.transport);
                let port_ref = Arc::clone(&inner.dart_port);
                let cached_addr = Arc::clone(&inner.local_onion_addr);
                let peer_id = inner.peer_id;
                inner.runtime.spawn(async move {
                    let info = PeerEndpointInfo {
                        peer_id,
                        display_name: None,
                        lan_addrs: vec![],
                    };
                    match transport.start(info).await {
                        Ok(()) => {
                            let onion_addr = transport.local_onion_addr().await.unwrap_or_default();
                            if let Ok(mut guard) = cached_addr.lock() {
                                *guard = if onion_addr.is_empty() {
                                    None
                                } else {
                                    Some(onion_addr.clone())
                                };
                            }
                            post_rpc_result(&port_ref, req_id, MESH_P2P_OK, onion_addr.as_bytes());
                        }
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_connect_async(
        handle: *mut TorTransportHandle,
        req_id: u64,
        onion_addr_ptr: *const u8,
        onion_addr_len: usize,
        expected_peer_id_ptr: *const u8,
        expected_peer_id_len: usize,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_connect_async", handle, || {
            let onion_addr = match read_utf8(onion_addr_ptr, onion_addr_len, "onion_addr") {
                Ok(s) => s,
                Err(code) => return code,
            };
            if let Err(e) = parse_onion_addr(&onion_addr) {
                set_last_error(e.to_string());
                return map_transport_error(&e);
            }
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
            match with_tor_mut(handle, |inner| {
                let transport = Arc::clone(&inner.transport);
                let port_ref = Arc::clone(&inner.dart_port);
                inner.runtime.spawn(async move {
                    match transport.connect(&onion_addr, expected_peer).await {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_send_frame_async(
        handle: *mut TorTransportHandle,
        req_id: u64,
        peer_ptr: *const u8,
        peer_len: usize,
        frame_ptr: *const u8,
        frame_len: usize,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_send_frame_async", handle, || {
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
            match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_set_group_commit_peers(
        handle: *mut TorTransportHandle,
        group_id_ptr: *const u8,
        group_id_len: usize,
        peer_pks_ptr: *const u8,
        peer_count: usize,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_set_group_commit_peers", handle, || {
            // SAFETY: Validate group_id and peer list.
            let group_id =
                match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) }
                {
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
            match with_tor_mut(handle, |inner| {
                update_group_commit_peers(&inner.commit_peers, group_id, peers)
            }) {
                Ok(()) => MESH_P2P_OK,
                Err(code) => code,
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_cache_commit(
        handle: *mut TorTransportHandle,
        group_id_ptr: *const u8,
        group_id_len: usize,
        epoch: u64,
        commit_ptr: *const u8,
        commit_len: usize,
        now: u64,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_cache_commit", handle, || {
            // SAFETY: Validate group_id and commit bytes.
            let group_id =
                match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) }
                {
                    Ok(b) if !b.is_empty() => b.to_vec(),
                    Ok(_) => {
                        set_last_error("group_id cannot be empty");
                        return MESH_P2P_ERR_INVALID_ARG;
                    }
                    Err(code) => return code,
                };
            let commit_bytes = match unsafe { read_bytes(commit_ptr, commit_len, MAX_FRAME_BYTES) }
            {
                Ok(b) if !b.is_empty() => Bytes::copy_from_slice(b),
                Ok(_) => {
                    set_last_error("commit_bytes cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
            match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_fetch_commits_async(
        handle: *mut TorTransportHandle,
        req_id: u64,
        peer_ptr: *const u8,
        peer_len: usize,
        group_id_ptr: *const u8,
        group_id_len: usize,
        from_epoch: u64,
    ) -> i32 {
        ffi_guard_tor("mesh_chat_p2p_tor_fetch_commits_async", handle, || {
            // SAFETY: Validate 32-byte peer ID and group_id.
            let peer_pk = match unsafe { read_fixed_32(peer_ptr, peer_len, "peer_id") } {
                Ok(pk) => PeerId(pk),
                Err(code) => return code,
            };
            let group_id =
                match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) }
                {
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
            match with_tor_mut(handle, |inner| {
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
    pub unsafe extern "C" fn mesh_chat_p2p_tor_shutdown(handle: *mut TorTransportHandle) -> i32 {
        ffi_guard_tor(
            "mesh_chat_p2p_tor_shutdown",
            handle,
            || match with_tor_mut(handle, |inner| {
                inner.runtime.block_on(inner.transport.shutdown());
                if let Ok(mut guard) = inner.local_onion_addr.lock() {
                    *guard = None;
                }
                Ok(())
            }) {
                Ok(()) => MESH_P2P_OK,
                Err(code) => code,
            },
        )
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_free(handle: *mut TorTransportHandle) {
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
}

#[cfg(not(target_os = "ios"))]
pub use imp::*;

#[cfg(target_os = "ios")]
mod ios_stub {
    use crate::{MESH_P2P_ERR_PROTOCOL, clear_last_error, set_last_error};

    const TOR_IOS_UNSUPPORTED_MSG: &str = "Tor transport is not currently supported on iOS (upstream arti/sysinfo iOS build limitation)";

    pub struct TorTransportHandle {
        _private: [u8; 0],
    }

    fn unsupported_tor() -> i32 {
        clear_last_error();
        set_last_error(TOR_IOS_UNSUPPORTED_MSG);
        MESH_P2P_ERR_PROTOCOL
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_parse_onion_addr(
        _addr_ptr: *const u8,
        _addr_len: usize,
        _out_host_buf: *mut *mut u8,
        _out_host_len: *mut usize,
        _out_port: *mut u16,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_create(
        _seed_ptr: *const u8,
        _seed_len: usize,
        _state_dir_ptr: *const u8,
        _state_dir_len: usize,
        _cache_dir_ptr: *const u8,
        _cache_dir_len: usize,
        _onion_port: u16,
        _hs_nickname_ptr: *const u8,
        _hs_nickname_len: usize,
        _connect_timeout_secs: u64,
        _max_credit_frames: usize,
        _max_credit_bytes: usize,
        _out_handle: *mut *mut TorTransportHandle,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_peer_id(
        _handle: *mut TorTransportHandle,
        _out_pk_32: *mut u8,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_local_onion_addr(
        _handle: *mut TorTransportHandle,
        _out_buf: *mut *mut u8,
        _out_len: *mut usize,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_register_port(
        _handle: *mut TorTransportHandle,
        _dart_port: i64,
        _generation: u64,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_grant_credits(
        _handle: *mut TorTransportHandle,
        _generation: u64,
        _frames: usize,
        _bytes: usize,
        _out_applied: *mut u8,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_start_async(
        _handle: *mut TorTransportHandle,
        _req_id: u64,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_connect_async(
        _handle: *mut TorTransportHandle,
        _req_id: u64,
        _onion_addr_ptr: *const u8,
        _onion_addr_len: usize,
        _expected_peer_id_ptr: *const u8,
        _expected_peer_id_len: usize,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_send_frame_async(
        _handle: *mut TorTransportHandle,
        _req_id: u64,
        _peer_ptr: *const u8,
        _peer_len: usize,
        _frame_ptr: *const u8,
        _frame_len: usize,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_set_group_commit_peers(
        _handle: *mut TorTransportHandle,
        _group_id_ptr: *const u8,
        _group_id_len: usize,
        _peer_pks_ptr: *const u8,
        _peer_count: usize,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_cache_commit(
        _handle: *mut TorTransportHandle,
        _group_id_ptr: *const u8,
        _group_id_len: usize,
        _epoch: u64,
        _commit_ptr: *const u8,
        _commit_len: usize,
        _now: u64,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_fetch_commits_async(
        _handle: *mut TorTransportHandle,
        _req_id: u64,
        _peer_ptr: *const u8,
        _peer_len: usize,
        _group_id_ptr: *const u8,
        _group_id_len: usize,
        _from_epoch: u64,
    ) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_shutdown(_handle: *mut TorTransportHandle) -> i32 {
        unsupported_tor()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mesh_chat_p2p_tor_free(_handle: *mut TorTransportHandle) {}
}

#[cfg(target_os = "ios")]
pub use ios_stub::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_tor_seed_ffi_validates_inputs_and_matches_kat() {
        let master = [0x42u8; 32];
        let mut out = [0u8; 32];

        // SAFETY: `master` and `out` are valid 32-byte stack buffers.
        let rc = unsafe {
            mesh_chat_p2p_derive_tor_seed(master.as_ptr(), master.len(), out.as_mut_ptr())
        };
        assert_eq!(rc, MESH_P2P_OK);
        assert_eq!(
            out,
            [
                0x0a, 0xdd, 0x27, 0xeb, 0x42, 0x67, 0x65, 0x3e, 0x45, 0x1c, 0xb8, 0x42, 0xdf, 0xca,
                0xc8, 0x0a, 0x2b, 0x4e, 0xa2, 0xd0, 0x8c, 0xfe, 0xe8, 0x48, 0xf9, 0x42, 0x2e, 0x48,
                0x06, 0xa4, 0x2f, 0xf1,
            ]
        );

        // SAFETY: Testing null `out_seed32` rejection.
        let rc_null_out = unsafe {
            mesh_chat_p2p_derive_tor_seed(master.as_ptr(), master.len(), std::ptr::null_mut())
        };
        assert_eq!(rc_null_out, MESH_P2P_ERR_INVALID_ARG);

        // SAFETY: Testing null `master_seed_ptr` rejection.
        let rc_null_in =
            unsafe { mesh_chat_p2p_derive_tor_seed(std::ptr::null(), 32, out.as_mut_ptr()) };
        assert_eq!(rc_null_in, MESH_P2P_ERR_INVALID_ARG);

        for bad_len in [16usize, 33usize] {
            let buf = vec![0x42u8; bad_len];
            // SAFETY: `buf` has length `bad_len` and `out` is a 32-byte buffer.
            let rc_len =
                unsafe { mesh_chat_p2p_derive_tor_seed(buf.as_ptr(), buf.len(), out.as_mut_ptr()) };
            assert_eq!(rc_len, MESH_P2P_ERR_INVALID_ARG);
        }
    }
}
