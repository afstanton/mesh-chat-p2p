use std::panic::{AssertUnwindSafe, catch_unwind};

use bytes::Bytes;
use mesh_chat_p2p::limits::{CARRIER_MAX_GROUP_ID_BYTES, MAX_FRAME_BYTES};
use mesh_chat_p2p::wire::encode_commit_fetch_resp;
use mesh_chat_p2p::{CarrierCache, CarrierConfig, CommitFetchResponse, PeerId};

use crate::{
    MESH_P2P_ERR_INVALID_ARG, MESH_P2P_ERR_PANIC, MESH_P2P_ERR_POISONED, MESH_P2P_ERR_TOO_LARGE,
    MESH_P2P_OK, extract_panic_message, map_transport_error, read_bytes, read_fixed_32,
    set_last_error, write_owned_bytes,
};

const MAX_CARRIER_TOTAL_BYTES_CEILING: usize = 128 * 1024 * 1024;
const MAX_COMMITS_PER_GROUP_CEILING: usize = 256;

pub struct CarrierCacheHandle {
    inner: Option<CarrierCache>,
    poisoned: bool,
}

fn ffi_guard_carrier(
    op_name: &str,
    handle: *mut CarrierCacheHandle,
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

fn with_carrier_mut<T>(
    handle: *mut CarrierCacheHandle,
    f: impl FnOnce(&mut CarrierCache) -> Result<T, i32>,
) -> Result<T, i32> {
    if handle.is_null() {
        set_last_error("null CarrierCacheHandle");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    }
    // SAFETY: Caller passes an opaque handle on the owning isolate.
    let wrapper = unsafe { &mut *handle };
    if wrapper.poisoned {
        set_last_error("CarrierCacheHandle is poisoned after an earlier native panic");
        return Err(MESH_P2P_ERR_POISONED);
    }
    let Some(ref mut cache) = wrapper.inner else {
        set_last_error("CarrierCacheHandle has been freed");
        return Err(MESH_P2P_ERR_INVALID_ARG);
    };
    f(cache)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_create(
    max_total_bytes: usize,
    max_per_peer_bytes: usize,
    ttl_secs: u64,
    max_commits_per_group: usize,
    out_handle: *mut *mut CarrierCacheHandle,
) -> i32 {
    crate::ffi_guard("mesh_chat_p2p_carrier_create", || {
        if out_handle.is_null() {
            set_last_error("null out_handle");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        if max_total_bytes == 0 || max_total_bytes > MAX_CARRIER_TOTAL_BYTES_CEILING {
            set_last_error(format!(
                "max_total_bytes must be 1..={MAX_CARRIER_TOTAL_BYTES_CEILING}, got {max_total_bytes}"
            ));
            return if max_total_bytes == 0 {
                MESH_P2P_ERR_INVALID_ARG
            } else {
                MESH_P2P_ERR_TOO_LARGE
            };
        }
        if max_per_peer_bytes == 0 || max_per_peer_bytes > max_total_bytes {
            set_last_error(format!(
                "max_per_peer_bytes must be 1..={max_total_bytes}, got {max_per_peer_bytes}"
            ));
            return MESH_P2P_ERR_INVALID_ARG;
        }
        if max_commits_per_group > MAX_COMMITS_PER_GROUP_CEILING {
            set_last_error(format!(
                "max_commits_per_group must be <= {MAX_COMMITS_PER_GROUP_CEILING}, got {max_commits_per_group}"
            ));
            return MESH_P2P_ERR_TOO_LARGE;
        }
        let cache = CarrierCache::new(CarrierConfig {
            max_total_bytes,
            max_per_peer_bytes,
            ttl_secs,
            max_commits_per_group,
        });
        let boxed = Box::new(CarrierCacheHandle {
            inner: Some(cache),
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
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_enqueue(
    handle: *mut CarrierCacheHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    target_peer_ptr: *const u8,
    target_peer_len: usize,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    frame_ptr: *const u8,
    frame_len: usize,
    now: u64,
    out_inserted: *mut u8,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_enqueue", handle, || {
        if out_inserted.is_null() {
            set_last_error("null out_inserted");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        // SAFETY: Validate input buffers.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b.to_vec(),
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let target_peer =
            match unsafe { read_fixed_32(target_peer_ptr, target_peer_len, "target_peer") } {
                Ok(pk) => PeerId(pk),
                Err(code) => return code,
            };
        let delivery_id =
            match unsafe { read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") } {
                Ok(id) => id,
                Err(code) => return code,
            };
        let frame = match unsafe { read_bytes(frame_ptr, frame_len, MAX_FRAME_BYTES) } {
            Ok(b) => Bytes::copy_from_slice(b),
            Err(code) => return code,
        };
        match with_carrier_mut(handle, |cache| {
            let inserted = cache
                .enqueue_for_peer(group_id, target_peer, delivery_id, frame, now)
                .map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })?;
            // SAFETY: `out_inserted` checked non-null above.
            unsafe {
                *out_inserted = u8::from(inserted);
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_peek_for_peer(
    handle: *mut CarrierCacheHandle,
    target_peer_ptr: *const u8,
    target_peer_len: usize,
    now: u64,
    out_json_buf: *mut *mut u8,
    out_json_len: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_peek_for_peer", handle, || {
        // SAFETY: Validate 32-byte target_peer.
        let target_peer =
            match unsafe { read_fixed_32(target_peer_ptr, target_peer_len, "target_peer") } {
                Ok(pk) => PeerId(pk),
                Err(code) => return code,
            };
        match with_carrier_mut(handle, |cache| {
            let frames = cache.peek_for_peer(&target_peer, now);
            let total_len = 4usize
                + frames
                    .iter()
                    .map(|f| 2 + f.group_id.len() + 32 + 32 + 8 + 8 + 4 + f.frame.len())
                    .sum::<usize>();
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&(frames.len() as u32).to_be_bytes());
            for f in frames {
                out.extend_from_slice(&(f.group_id.len() as u16).to_be_bytes());
                out.extend_from_slice(&f.group_id);
                out.extend_from_slice(&f.target_peer.0);
                out.extend_from_slice(&f.delivery_id);
                out.extend_from_slice(&f.cached_at.to_be_bytes());
                out.extend_from_slice(&f.expires_at.to_be_bytes());
                out.extend_from_slice(&(f.frame.len() as u32).to_be_bytes());
                out.extend_from_slice(&f.frame);
            }
            // SAFETY: Output pointers validated inside `write_owned_bytes`.
            unsafe { write_owned_bytes(out, out_json_buf, out_json_len) }
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_confirm_delivered(
    handle: *mut CarrierCacheHandle,
    target_peer_ptr: *const u8,
    target_peer_len: usize,
    delivery_id_ptr: *const u8,
    delivery_id_len: usize,
    out_removed: *mut u8,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_confirm_delivered", handle, || {
        if out_removed.is_null() {
            set_last_error("null out_removed");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        // SAFETY: Validate 32-byte target_peer and delivery_id.
        let target_peer =
            match unsafe { read_fixed_32(target_peer_ptr, target_peer_len, "target_peer") } {
                Ok(pk) => PeerId(pk),
                Err(code) => return code,
            };
        let delivery_id =
            match unsafe { read_fixed_32(delivery_id_ptr, delivery_id_len, "delivery_id") } {
                Ok(id) => id,
                Err(code) => return code,
            };
        match with_carrier_mut(handle, |cache| {
            let removed = cache.confirm_delivered(&target_peer, &delivery_id);
            // SAFETY: `out_removed` checked non-null above.
            unsafe {
                *out_removed = u8::from(removed);
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_purge_peer_in_group(
    handle: *mut CarrierCacheHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    peer_ptr: *const u8,
    peer_len: usize,
    out_removed: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_purge_peer_in_group", handle, || {
        if out_removed.is_null() {
            set_last_error("null out_removed");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        // SAFETY: Validate group_id and peer.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        let peer = match unsafe { read_fixed_32(peer_ptr, peer_len, "peer") } {
            Ok(pk) => PeerId(pk),
            Err(code) => return code,
        };
        match with_carrier_mut(handle, |cache| {
            let removed = cache.purge_peer_in_group(group_id, &peer);
            // SAFETY: `out_removed` checked non-null above.
            unsafe {
                *out_removed = removed;
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_purge_group(
    handle: *mut CarrierCacheHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    out_removed: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_purge_group", handle, || {
        if out_removed.is_null() {
            set_last_error("null out_removed");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        // SAFETY: Validate group_id.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        match with_carrier_mut(handle, |cache| {
            let removed = cache.purge_group(group_id);
            // SAFETY: `out_removed` checked non-null above.
            unsafe {
                *out_removed = removed;
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_prune_expired(
    handle: *mut CarrierCacheHandle,
    now: u64,
    out_removed: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_prune_expired", handle, || {
        if out_removed.is_null() {
            set_last_error("null out_removed");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        match with_carrier_mut(handle, |cache| {
            let removed = cache.prune_expired(now);
            // SAFETY: `out_removed` checked non-null above.
            unsafe {
                *out_removed = removed;
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_cache_commit(
    handle: *mut CarrierCacheHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    epoch: u64,
    commit_ptr: *const u8,
    commit_len: usize,
    now: u64,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_cache_commit", handle, || {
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
        match with_carrier_mut(handle, |cache| {
            cache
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
pub unsafe extern "C" fn mesh_chat_p2p_carrier_commits_from_epoch(
    handle: *mut CarrierCacheHandle,
    group_id_ptr: *const u8,
    group_id_len: usize,
    from_epoch: u64,
    now: u64,
    out_buf: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_commits_from_epoch", handle, || {
        // SAFETY: Validate group_id.
        let group_id =
            match unsafe { read_bytes(group_id_ptr, group_id_len, CARRIER_MAX_GROUP_ID_BYTES) } {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => {
                    set_last_error("group_id cannot be empty");
                    return MESH_P2P_ERR_INVALID_ARG;
                }
                Err(code) => return code,
            };
        match with_carrier_mut(handle, |cache| {
            let commits = cache.commits_from_epoch(group_id, from_epoch, now);
            let encoded =
                encode_commit_fetch_resp(&CommitFetchResponse { commits }).map_err(|e| {
                    set_last_error(e.to_string());
                    map_transport_error(&e)
                })?;
            // SAFETY: Output pointers validated inside `write_owned_bytes`.
            unsafe { write_owned_bytes(encoded, out_buf, out_len) }
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_stats(
    handle: *mut CarrierCacheHandle,
    out_total_bytes: *mut usize,
    out_pending_frames: *mut usize,
) -> i32 {
    ffi_guard_carrier("mesh_chat_p2p_carrier_stats", handle, || {
        if out_total_bytes.is_null() || out_pending_frames.is_null() {
            set_last_error("null output stats pointer");
            return MESH_P2P_ERR_INVALID_ARG;
        }
        match with_carrier_mut(handle, |cache| {
            // SAFETY: Output pointers checked non-null above.
            unsafe {
                *out_total_bytes = cache.total_bytes();
                *out_pending_frames = cache.pending_frame_count();
            }
            Ok(())
        }) {
            Ok(()) => MESH_P2P_OK,
            Err(code) => code,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mesh_chat_p2p_carrier_free(handle: *mut CarrierCacheHandle) {
    if !handle.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller transfers ownership back to Rust.
            let _ = unsafe { Box::from_raw(handle) };
        }));
    }
}
