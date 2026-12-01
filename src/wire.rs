use bytes::{BufMut, Bytes, BytesMut};

use crate::error::TransportError;
use crate::limits::{
    CARRIER_MAX_GROUP_ID_BYTES, MAX_COMMIT_FETCH_COUNT, MAX_COMMIT_FETCH_RESPONSE_BYTES,
    MAX_FRAME_BYTES, MAX_RANGE_CHUNKS,
};
use crate::types::{BlobRangeRequest, CommitEntry, CommitFetchRequest, CommitFetchResponse};

/// Fixed wire size of an encoded [`BlobRangeRequest`] (`32 + 8 + 8 = 48` bytes).
pub const BLOB_RANGE_REQ_BYTES: usize = 48;

/// Encode a [`BlobRangeRequest`] into 48 deterministic bytes.
pub fn encode_blob_range_req(req: &BlobRangeRequest) -> Result<Vec<u8>, TransportError> {
    if req.chunk_count == 0 || req.chunk_count > MAX_RANGE_CHUNKS {
        return Err(TransportError::InvalidArgument(format!(
            "chunk_count must be 1..={MAX_RANGE_CHUNKS}"
        )));
    }
    let mut out = Vec::with_capacity(BLOB_RANGE_REQ_BYTES);
    out.extend_from_slice(&req.blob_hash);
    out.extend_from_slice(&req.start_chunk.to_be_bytes());
    out.extend_from_slice(&req.chunk_count.to_be_bytes());
    Ok(out)
}

/// Decode a 48-byte [`BlobRangeRequest`].
pub fn decode_blob_range_req(bytes: &[u8]) -> Result<BlobRangeRequest, TransportError> {
    if bytes.len() != BLOB_RANGE_REQ_BYTES {
        return Err(TransportError::Protocol(format!(
            "invalid blob range request length {}",
            bytes.len()
        )));
    }
    let mut blob_hash = [0u8; 32];
    blob_hash.copy_from_slice(&bytes[0..32]);
    let start_chunk = u64::from_be_bytes(bytes[32..40].try_into().expect("8 bytes"));
    let chunk_count = u64::from_be_bytes(bytes[40..48].try_into().expect("8 bytes"));
    if chunk_count == 0 || chunk_count > MAX_RANGE_CHUNKS {
        return Err(TransportError::InvalidArgument(format!(
            "chunk_count must be 1..={MAX_RANGE_CHUNKS}"
        )));
    }
    Ok(BlobRangeRequest {
        blob_hash,
        start_chunk,
        chunk_count,
    })
}

/// Encode a [`CommitFetchRequest`] with strict group ID bounds.
pub fn encode_commit_fetch_req(req: &CommitFetchRequest) -> Result<Vec<u8>, TransportError> {
    if req.group_id.is_empty() || req.group_id.len() > CARRIER_MAX_GROUP_ID_BYTES {
        return Err(TransportError::InvalidArgument(format!(
            "group_id length must be 1..={CARRIER_MAX_GROUP_ID_BYTES}"
        )));
    }
    let mut out = Vec::with_capacity(2 + req.group_id.len() + 8);
    out.extend_from_slice(&(req.group_id.len() as u16).to_be_bytes());
    out.extend_from_slice(&req.group_id);
    out.extend_from_slice(&req.from_epoch.to_be_bytes());
    Ok(out)
}

/// Decode a [`CommitFetchRequest`], validating group ID length before allocating.
pub fn decode_commit_fetch_req(bytes: &[u8]) -> Result<CommitFetchRequest, TransportError> {
    if bytes.len() < 10 {
        return Err(TransportError::Protocol(
            "commit fetch request too short".to_string(),
        ));
    }
    let gid_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if gid_len == 0 || gid_len > CARRIER_MAX_GROUP_ID_BYTES {
        return Err(TransportError::InvalidArgument(format!(
            "group_id length must be 1..={CARRIER_MAX_GROUP_ID_BYTES}"
        )));
    }
    let expected = 2 + gid_len + 8;
    if bytes.len() != expected {
        return Err(TransportError::Protocol(format!(
            "commit fetch request length mismatch: {} != {expected}",
            bytes.len()
        )));
    }
    let group_id = bytes[2..2 + gid_len].to_vec();
    let from_epoch = u64::from_be_bytes(bytes[2 + gid_len..expected].try_into().expect("8 bytes"));
    Ok(CommitFetchRequest {
        group_id,
        from_epoch,
    })
}

/// Encode a [`CommitFetchResponse`], enforcing count, per-commit, and total response bounds.
pub fn encode_commit_fetch_resp(resp: &CommitFetchResponse) -> Result<Vec<u8>, TransportError> {
    if resp.commits.len() > MAX_COMMIT_FETCH_COUNT {
        return Err(TransportError::TooLarge {
            size: resp.commits.len(),
            max: MAX_COMMIT_FETCH_COUNT,
        });
    }
    let mut total_bytes: usize = 2;
    for entry in &resp.commits {
        if entry.commit_bytes.is_empty() || entry.commit_bytes.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: entry.commit_bytes.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        total_bytes = total_bytes
            .checked_add(12)
            .and_then(|v| v.checked_add(entry.commit_bytes.len()))
            .ok_or(TransportError::TooLarge {
                size: usize::MAX,
                max: MAX_COMMIT_FETCH_RESPONSE_BYTES,
            })?;
        if total_bytes > MAX_COMMIT_FETCH_RESPONSE_BYTES {
            return Err(TransportError::TooLarge {
                size: total_bytes,
                max: MAX_COMMIT_FETCH_RESPONSE_BYTES,
            });
        }
    }
    let mut out = BytesMut::with_capacity(total_bytes);
    out.put_u16(resp.commits.len() as u16);
    for entry in &resp.commits {
        out.put_u64(entry.epoch);
        out.put_u32(entry.commit_bytes.len() as u32);
        out.extend_from_slice(&entry.commit_bytes);
    }
    Ok(out.to_vec())
}

/// Decode a [`CommitFetchResponse`], enforcing count and byte ceilings before allocating.
pub fn decode_commit_fetch_resp(bytes: &[u8]) -> Result<CommitFetchResponse, TransportError> {
    if bytes.len() > MAX_COMMIT_FETCH_RESPONSE_BYTES {
        return Err(TransportError::TooLarge {
            size: bytes.len(),
            max: MAX_COMMIT_FETCH_RESPONSE_BYTES,
        });
    }
    if bytes.len() < 2 {
        return Err(TransportError::Protocol(
            "commit fetch response too short".to_string(),
        ));
    }
    let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if count > MAX_COMMIT_FETCH_COUNT {
        return Err(TransportError::TooLarge {
            size: count,
            max: MAX_COMMIT_FETCH_COUNT,
        });
    }
    let mut offset = 2usize;
    let mut commits = Vec::with_capacity(count);
    let mut last_epoch: Option<u64> = None;
    for _ in 0..count {
        if offset + 12 > bytes.len() {
            return Err(TransportError::Protocol(
                "truncated commit entry header".to_string(),
            ));
        }
        let epoch = u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("8 bytes"));
        if let Some(prev) = last_epoch
            && epoch <= prev
        {
            return Err(TransportError::Protocol(format!(
                "commit fetch response epochs must be strictly ascending ({epoch} <= {prev})"
            )));
        }
        last_epoch = Some(epoch);
        let len = u32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().expect("4 bytes"))
            as usize;
        offset += 12;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: len,
                max: MAX_FRAME_BYTES,
            });
        }
        if offset + len > bytes.len() {
            return Err(TransportError::Protocol(
                "truncated commit entry payload".to_string(),
            ));
        }
        let commit_bytes = Bytes::copy_from_slice(&bytes[offset..offset + len]);
        offset += len;
        commits.push(CommitEntry {
            epoch,
            commit_bytes,
        });
    }
    if offset != bytes.len() {
        return Err(TransportError::Protocol(
            "trailing bytes in commit fetch response".to_string(),
        ));
    }
    Ok(CommitFetchResponse { commits })
}

/// Validate that a [`CommitFetchResponse`] contains strictly ascending epochs
/// all `>= from_epoch`.
pub fn validate_commit_fetch_resp(
    resp: &CommitFetchResponse,
    from_epoch: u64,
) -> Result<(), TransportError> {
    let mut prev: Option<u64> = None;
    for entry in &resp.commits {
        if entry.epoch < from_epoch {
            return Err(TransportError::Protocol(format!(
                "commit epoch {} is older than requested from_epoch {}",
                entry.epoch, from_epoch
            )));
        }
        if let Some(p) = prev
            && entry.epoch <= p
        {
            return Err(TransportError::Protocol(format!(
                "commit epochs must be strictly ascending ({} <= {p})",
                entry.epoch
            )));
        }
        prev = Some(entry.epoch);
    }
    Ok(())
}
