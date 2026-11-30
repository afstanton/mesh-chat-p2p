use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use crate::error::TransportError;
use crate::limits::{DEFAULT_CREDIT_BYTES, DEFAULT_CREDIT_FRAMES, MAX_FRAME_BYTES};

#[derive(Debug)]
struct CreditState {
    generation: u64,
    avail_frames: usize,
    avail_bytes: usize,
}

/// Generation-tagged frame and byte credit budget for bounded async-to-FFI
/// delivery.
///
/// Each consumer generation (e.g., a Dart `VaultEngineIsolate` instance)
/// registers a strictly increasing generation ID. Generation transitions,
/// acquisitions, and credit grants are serialized under a single mutex so
/// stale-generation acknowledgments can never replenish a newer generation.
#[derive(Debug)]
pub struct CreditGate {
    max_frames: usize,
    max_bytes: usize,
    state: Mutex<CreditState>,
    notify: Notify,
}

impl Default for CreditGate {
    fn default() -> Self {
        Self::new(DEFAULT_CREDIT_FRAMES, DEFAULT_CREDIT_BYTES)
    }
}

impl CreditGate {
    /// Create a new gate with the given frame and byte capacities.
    pub fn new(max_frames: usize, max_bytes: usize) -> Self {
        let max_frames = max_frames.max(1);
        let max_bytes = max_bytes.max(MAX_FRAME_BYTES);
        Self {
            max_frames,
            max_bytes,
            state: Mutex::new(CreditState {
                generation: 1,
                avail_frames: max_frames,
                avail_bytes: max_bytes,
            }),
            notify: Notify::new(),
        }
    }

    /// Current active generation ID.
    pub fn generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }

    /// Advance to a strictly higher generation and reset available credits to
    /// full capacity.
    pub fn register_generation(&self, new_generation: u64) -> Result<(), TransportError> {
        let mut guard = self.state.lock().unwrap();
        if new_generation <= guard.generation {
            return Err(TransportError::InvalidArgument(format!(
                "new generation ({new_generation}) must exceed current ({})",
                guard.generation
            )));
        }
        guard.generation = new_generation;
        guard.avail_frames = self.max_frames;
        guard.avail_bytes = self.max_bytes;
        drop(guard);
        self.notify.notify_waiters();
        Ok(())
    }

    /// Available frame credits.
    pub fn available_frames(&self) -> usize {
        self.state.lock().unwrap().avail_frames
    }

    /// Available byte credits.
    pub fn available_bytes(&self) -> usize {
        self.state.lock().unwrap().avail_bytes
    }

    /// Acquire credit for a single inbound frame of `byte_len` bytes, waiting
    /// asynchronously until both frame and byte credits are available.
    pub async fn acquire(&self, byte_len: usize) -> Result<u64, TransportError> {
        if byte_len > self.max_bytes {
            return Err(TransportError::TooLarge {
                size: byte_len,
                max: self.max_bytes,
            });
        }
        loop {
            // Register and enable the notification future *before* checking state
            // so a concurrent `grant_credits` cannot be missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut guard = self.state.lock().unwrap();
                if guard.avail_frames > 0 && guard.avail_bytes >= byte_len {
                    guard.avail_frames -= 1;
                    guard.avail_bytes -= byte_len;
                    return Ok(guard.generation);
                }
            }

            notified.await;
        }
    }

    /// Return `frames` and `bytes` credits for `generation`. Grants for any
    /// non-current generation are ignored and return `false`.
    pub fn grant_credits(&self, generation: u64, frames: usize, bytes: usize) -> bool {
        let mut guard = self.state.lock().unwrap();
        if generation != guard.generation {
            return false;
        }
        if frames > 0 {
            guard.avail_frames = guard
                .avail_frames
                .saturating_add(frames)
                .min(self.max_frames);
        }
        if bytes > 0 {
            guard.avail_bytes = guard.avail_bytes.saturating_add(bytes).min(self.max_bytes);
        }
        drop(guard);
        self.notify.notify_waiters();
        true
    }
}

/// Shared handle to a [`CreditGate`].
pub type SharedCreditGate = Arc<CreditGate>;
