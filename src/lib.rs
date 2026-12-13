//! BreviTeams: read and send Microsoft Teams messages from AI agents (MCP) and the CLI,
//! as the signed-in user, from a server of your own.

pub mod card;
pub mod cloudflare;
pub mod cloudflared;
pub mod crypto;
pub mod daemon;
pub mod error;
pub mod graph;
pub mod images;
pub mod model;
pub mod paths;
pub mod teams;
pub mod tools;
pub mod vault;

pub use error::{Error, Result};
pub use model::*;
pub use vault::{TOKEN_PREFIX, Vault};

/// Shared HTTP client. Uses the operating system's certificates, so it also
/// works behind corporate proxies.
pub(crate) fn http_agent(timeout: std::time::Duration, status_as_error: bool) -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig};
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(status_as_error)
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}
