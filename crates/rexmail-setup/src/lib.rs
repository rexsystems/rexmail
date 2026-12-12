//! The rexmail setup wizard.
//!
//! `rexmail setup` asks for the domain, checks that this machine can run a
//! mail server, writes the config, creates the first account and DKIM keys,
//! and publishes the DNS records: through the Cloudflare API when the
//! domain's DNS is there, otherwise as a list to add by hand. It shows every
//! DNS change before making it, and never replaces a record that points
//! somewhere else without asking.

pub mod checks;
pub mod cloudflare;
pub mod plan;
pub mod records;
pub mod wizard;

pub use wizard::{DnsMode, SetupArgs, run};
