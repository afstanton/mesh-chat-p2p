use async_trait::async_trait;
use bytes::Bytes;

use crate::error::TransportError;
use crate::limits::MAX_BLE_FRAME_BYTES;
use crate::types::PeerId;

/// Validates a BLE small-frame payload against [`MAX_BLE_FRAME_BYTES`] (512 B).
///
/// MLS `Welcome` frames, `HistoryOffer`s, and blobs exceed BLE MTU bounds and
/// must be routed over LAN or internet P2P transports instead.
pub fn validate_ble_frame(frame: &[u8]) -> Result<(), TransportError> {
    if frame.is_empty() {
        return Err(TransportError::InvalidArgument(
            "BLE frame cannot be empty".to_string(),
        ));
    }
    if frame.len() > MAX_BLE_FRAME_BYTES {
        return Err(TransportError::TooLarge {
            size: frame.len(),
            max: MAX_BLE_FRAME_BYTES,
        });
    }
    Ok(())
}

/// Platform-provided BLE small-frame link (used for Encounter ceremonies and
/// bounded control/setup messages <= 512 bytes).
#[async_trait]
pub trait BleLink: Send + Sync {
    async fn send_small_frame(&self, peer: &PeerId, frame: Bytes) -> Result<(), TransportError>;
}
