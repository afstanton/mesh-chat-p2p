use thiserror::Error;

/// Errors returned by [`crate::MeshTransport`] and Stage 1 transport components.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("payload exceeds maximum size ({size} > {max} bytes)")]
    TooLarge { size: usize, max: usize },

    #[error("peer authentication failed: {0}")]
    AuthFailed(String),

    #[error("connected endpoint identity mismatch: expected {expected}, got {actual}")]
    EndpointMismatch { expected: String, actual: String },

    #[error("peer not found or not connected: {0}")]
    PeerNotFound(String),

    #[error("backpressure credit budget exhausted")]
    Backpressure,

    #[error("transport operation timed out")]
    Timeout,

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("transport is closed")]
    Closed,
}
