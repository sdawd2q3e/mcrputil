//! Error types for mcrputil operations

use std::fmt;
use std::io;

/// Custom error type for mcrputil operations
#[derive(Debug)]
pub enum McrpError {
    /// IO error occurred
    Io(io::Error),
    /// JSON parsing or serialization error
    Json(serde_json::Error),
    /// Invalid key length
    InvalidKeyLength { expected: usize, got: usize },
    /// Manifest file not found or invalid
    InvalidManifest(String),
    /// Contents file not found or invalid
    InvalidContents(String),
    /// Encryption/decryption error
    CryptoError(String),
    /// File path error
    PathError(String),
}

impl fmt::Display for McrpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            McrpError::Io(err) => write!(f, "IO error: {}", err),
            McrpError::Json(err) => write!(f, "JSON error: {}", err),
            McrpError::InvalidKeyLength { expected, got } => {
                write!(f, "Invalid key length: expected {}, got {}", expected, got)
            }
            McrpError::InvalidManifest(msg) => write!(f, "Invalid manifest: {}", msg),
            McrpError::InvalidContents(msg) => write!(f, "Invalid contents: {}", msg),
            McrpError::CryptoError(msg) => write!(f, "Crypto error: {}", msg),
            McrpError::PathError(msg) => write!(f, "Path error: {}", msg),
        }
    }
}

impl std::error::Error for McrpError {}

impl From<io::Error> for McrpError {
    fn from(err: io::Error) -> Self {
        McrpError::Io(err)
    }
}

impl From<serde_json::Error> for McrpError {
    fn from(err: serde_json::Error) -> Self {
        McrpError::Json(err)
    }
}

/// Result type alias for mcrputil operations
pub type Result<T> = std::result::Result<T, McrpError>;
