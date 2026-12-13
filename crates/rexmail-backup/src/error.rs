/// Why a backup or restore failed. Messages never carry a passphrase or a
/// storage secret.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("not a usable archive: {0}")]
    Format(String),
    #[error("the archive failed its integrity check: {0}")]
    Integrity(String),
    #[error("wrong passphrase, or the archive was changed")]
    Passphrase,
    #[error("no backup passphrase is set; create one first")]
    NoPassphrase,
    #[error("randomness is not available")]
    Random,
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("storage: {0}")]
    Remote(String),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("store: {0}")]
    Store(#[from] rexmail_store::StoreError),
    #[error("calendars and contacts: {0}")]
    Dav(#[from] rexmail_dav::db::DbError),
    #[error("{0}")]
    Vault(#[from] rexmail_vault::VaultError),
}

pub type Result<T> = std::result::Result<T, BackupError>;
