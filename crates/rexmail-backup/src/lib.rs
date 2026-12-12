//! Backups and restores for rexmail.
//!
//! - Whole-server backups: every database, message, key and setting, so a
//!   new machine can take over. Scheduled ones are incremental between
//!   full backups: they hold only the messages their chain doesn't have.
//! - Per-domain and per-mailbox backups, restorable into a running server
//!   (as new, replacing, or merging into what is there). Single mailboxes
//!   can also be restored from whole-server backups.
//! - Archives are encrypted and authenticated (Argon2id, AES-256-GCM);
//!   see [`format`]. Every restore checks every byte before using it.
//! - Storage on this machine or in any S3-compatible bucket, on a
//!   schedule with retention.

pub mod archive;
pub mod catalog;
pub mod cli;
pub mod error;
pub mod export;
pub mod format;
pub mod restore;
pub mod s3;
pub mod schema;
pub mod service;
pub mod target;

pub use error::{BackupError, Result};
pub use service::{BackupScope, BackupService, TargetInput};
