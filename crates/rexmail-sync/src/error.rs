use crate::client::proto::ProtoError;

/// Why a sync job or one of its steps failed. Messages are meant for the
/// person who set up the job and never carry a password.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("cannot connect to {host}: {reason}")]
    Connect { host: String, reason: String },
    #[error("{0}")]
    Policy(String),
    #[error("TLS: {reason}")]
    Tls {
        reason: String,
        /// The SHA-256 fingerprint of the certificate the server showed.
        fingerprint: Option<String>,
    },
    #[error("the server refused the login: {0}")]
    Auth(String),
    #[error("the server answered: {0}")]
    Refused(String),
    #[error("IMAP: {0}")]
    Proto(#[from] ProtoError),
    #[error("timed out waiting for the server")]
    Timeout,
    #[error("the account's quota is full")]
    Quota,
    #[error("stopped")]
    Cancelled,
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("storage: {0}")]
    Store(#[from] rexmail_store::StoreError),
    #[error("sync database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Vault(#[from] rexmail_vault::VaultError),
}

pub type Result<T> = std::result::Result<T, SyncError>;
