use thiserror::Error;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("crypto: {0}")]
    Core(#[from] cq_core::CoreError),
    #[error("signal protocol: {0}")]
    Signal(String),
    #[error("not trusted: {0}")]
    Untrusted(&'static str),
    #[error("bad format: {0}")]
    Format(&'static str),
    #[error("no session with this device yet and no prekey bundle supplied")]
    NoSession,
    #[error("storage: {0}")]
    Storage(String),
}

impl From<libsignal_protocol::SignalProtocolError> for SessionError {
    fn from(e: libsignal_protocol::SignalProtocolError) -> Self {
        SessionError::Signal(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, SessionError>;

/// Map libsignal curve errors (whose type is not re-exported) into ours.
pub(crate) fn curve(e: impl std::fmt::Display) -> SessionError {
    SessionError::Signal(format!("curve: {e}"))
}
