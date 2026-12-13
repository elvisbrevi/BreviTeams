//! State of the background MCP server (`breviteams serve`):
//! `serve` announces its pid and address in `server.json`; anyone can query it or turn it off.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ServerInfo {
    pub pid: u32,
    pub addr: SocketAddr,
    /// The vault it serves.
    pub vault: PathBuf,
    /// Random identifier of this process; `/health` returns it to confirm the announcement
    /// isn't from a process that already died (without exposing machine details).
    pub instance: String,
    /// Public URL of the active tunnel: the fixed one from `breviteams setup` or a temporary Quick Tunnel one.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Why there is no public tunnel, if one was attempted and failed or went down.
    #[serde(default)]
    pub tunnel_error: Option<String>,
}

impl ServerInfo {
    /// URL of the MCP endpoint: the public one if there is a tunnel; otherwise the local one.
    pub fn url(&self) -> String {
        match &self.public_url {
            Some(u) => mcp_url(u),
            None => format!("http://{}/mcp", local(self.addr)),
        }
    }
}

/// Does the URL point to this machine (localhost, loopback or 0.0.0.0)?
fn is_local(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(h) => h.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn mcp_url(base: &str) -> String {
    format!(
        "{}/mcp",
        base.trim_end_matches('/').trim_end_matches("/mcp")
    )
}

/// What an agent needs to connect: URL and headers.
#[derive(Clone, Debug)]
pub struct Connection {
    pub url: String,
    pub headers: Vec<(String, String)>,
    /// `false` if the URL only works on this machine (no active tunnel).
    pub public: bool,
    /// Why the running server has no public tunnel.
    pub tunnel_error: Option<String>,
}

impl Connection {
    pub fn new(base_url: &str, token: &str, cf_access: Option<(String, String)>) -> Self {
        let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
        if let Some((id, secret)) = cf_access {
            headers.push(("CF-Access-Client-Id".into(), id));
            headers.push(("CF-Access-Client-Secret".into(), secret));
        }
        Self {
            url: mcp_url(base_url),
            headers,
            public: !is_local(base_url),
            tunnel_error: None,
        }
    }

    /// Warning for the user if the URL isn't fixed or doesn't work from other machines.
    pub fn warning(&self) -> Option<String> {
        if let Some(e) = &self.tunnel_error {
            Some(format!(
                "the server is on but has no public URL: {e}. It only works on this machine."
            ))
        } else if !self.public {
            Some(
                "only works on this machine: the server is off or was started without a tunnel \
                 (BREVITEAMS_NO_TUNNEL). Turn it on with the \"MCP server\" button or \
                 `breviteams server on` to get a public URL."
                    .into(),
            )
        } else if crate::cloudflared::is_quick_url(&self.url) {
            Some(
                "this is a temporary URL (Cloudflare Quick Tunnel): it changes every time the \
                 server is turned on, and you'll need to add the MCP server again. It's public: \
                 keep the command as safe as a password. For a fixed URL, set up your domain \
                 (Remote access in the app or `breviteams setup --hostname teams.your-domain.com`)."
                    .into(),
            )
        } else {
            None
        }
    }

    /// Command for Claude Code on the remote machine.
    pub fn claude_command(&self) -> String {
        let flags: String = self
            .headers
            .iter()
            .map(|(k, v)| format!(" --header \"{k}: {v}\""))
            .collect();
        format!(
            "claude mcp add --scope user --transport http breviteams {}{flags}",
            self.url
        )
    }

    /// Codex CLI (`~/.codex/config.toml`): `codex mcp add` can't set extra headers.
    pub fn codex_config(&self) -> String {
        // JSON string escapes are valid TOML basic strings.
        let q = |s: &str| serde_json::Value::from(s).to_string();
        let headers: Vec<String> = self
            .headers
            .iter()
            .map(|(k, v)| format!("{} = {}", q(k), q(v)))
            .collect();
        format!(
            "[mcp_servers.breviteams]\nurl = {}\nhttp_headers = {{ {} }}",
            q(&self.url),
            headers.join(", ")
        )
    }

    /// Gemini CLI command.
    pub fn gemini_command(&self) -> String {
        let flags: String = self
            .headers
            .iter()
            .map(|(k, v)| format!(" -H \"{k}: {v}\""))
            .collect();
        format!(
            "gemini mcp add -s user -t http breviteams {}{flags}",
            self.url
        )
    }

    /// Antigravity (`~/.gemini/config/mcp_config.json`).
    pub fn antigravity_config(&self) -> serde_json::Value {
        let mut c = self.config();
        let server = &mut c["mcpServers"]["breviteams"];
        server["serverUrl"] = server["url"].take();
        let server = server.as_object_mut().expect("object");
        server.remove("url");
        server.remove("type");
        c
    }

    /// `mcpServers` config for other clients (Cursor, Claude Desktop…).
    pub fn config(&self) -> serde_json::Value {
        let headers: serde_json::Map<String, serde_json::Value> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone().into()))
            .collect();
        serde_json::json!({"mcpServers": {"breviteams": {"type": "http", "url": self.url, "headers": headers}}})
    }
}

/// The server's connection. Uses the running server if there is one (its public URL only if the
/// tunnel is active: fixed with a domain, temporary without one); if it's off, the URL from
/// `breviteams setup` or the local one.
pub fn connection(
    token: &str,
    cloud: Option<&crate::cloudflare::CloudSetup>,
    running: Option<&ServerInfo>,
) -> Connection {
    let port = std::env::var("BREVITEAMS_PORT").unwrap_or_else(|_| "7879".into());
    let base = match (running, cloud) {
        (Some(i), _) => i
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", local(i.addr))),
        (None, Some(c)) => c.public_url(),
        (None, None) => format!("http://127.0.0.1:{port}"),
    };
    // Access headers only apply to the configured domain.
    let cf = cloud
        .filter(|c| c.public_url() == base)
        .and_then(|c| c.cf_access());
    Connection {
        tunnel_error: running.and_then(|i| i.tunnel_error.clone()),
        ..Connection::new(&base, token, cf)
    }
}

/// [`connection`], reading the token and config from the vault and the running server.
pub fn server_connection(vault: &mut crate::Vault) -> Result<Connection> {
    let token = vault.server_token()?;
    let cloud = vault.cloud_setup()?;
    Ok(connection(&token, cloud.as_ref(), running().as_ref()))
}

fn info_path() -> PathBuf {
    crate::paths::home_dir().join("server.json")
}

/// Error log of the server launched in the background.
pub fn log_path() -> PathBuf {
    crate::paths::home_dir().join("serve.log")
}

/// Random identifier of this process (returned by `/health`).
pub fn instance_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        use rand::RngCore;
        let mut b = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    })
}

/// Does `info` serve the vault `vault`?
pub fn serves(info: &ServerInfo, vault: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(&info.vault) == canon(vault)
}

/// Local URL to reach a server listening on `addr` (0.0.0.0 → loopback).
pub fn local_url(addr: SocketAddr) -> String {
    format!("http://{}", local(addr))
}

/// To query a server listening on 0.0.0.0 / ::, use the loopback.
fn local(addr: SocketAddr) -> SocketAddr {
    let mut a = addr;
    if a.ip().is_unspecified() {
        a.set_ip(if a.is_ipv4() {
            [127, 0, 0, 1].into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    a
}

/// While alive, the server shows as on. Dropping it deletes the announcement.
pub struct Announcement(ServerInfo);

impl Drop for Announcement {
    fn drop(&mut self) {
        if read().as_ref() == Some(&self.0) {
            let _ = std::fs::remove_file(info_path());
        }
    }
}

impl Announcement {
    /// Updates the announced tunnel (e.g. if it went down).
    pub fn set_tunnel(&mut self, public_url: Option<String>, error: Option<String>) -> Result<()> {
        self.0.public_url = public_url;
        self.0.tunnel_error = error;
        std::fs::write(info_path(), serde_json::to_vec(&self.0)?)?;
        Ok(())
    }
}

/// Called by `serve` once it's listening on `addr`.
pub fn announce(
    addr: SocketAddr,
    vault: &Path,
    public_url: Option<String>,
    tunnel_error: Option<String>,
) -> Result<Announcement> {
    let info = ServerInfo {
        pid: std::process::id(),
        addr,
        vault: vault.to_path_buf(),
        instance: instance_id().to_string(),
        public_url,
        tunnel_error,
    };
    std::fs::create_dir_all(crate::paths::home_dir())?;
    std::fs::write(info_path(), serde_json::to_vec(&info)?)?;
    Ok(Announcement(info))
}

fn read() -> Option<ServerInfo> {
    serde_json::from_slice(&std::fs::read(info_path()).ok()?).ok()
}

/// The running server, checked against its `/health` (it must answer with the same
/// identifier, so a stale announcement from a dead process doesn't count).
pub fn running() -> Option<ServerInfo> {
    let info = read()?;
    // No proxy: this is a request to this very machine.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(2)))
        .proxy(None)
        .build()
        .into();
    let body = agent
        .get(format!("http://{}/health", local(info.addr)))
        .call()
        .ok()?
        .body_mut()
        .read_to_string()
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    (v["name"] == "breviteams" && v["instance"] == info.instance.as_str()).then_some(info)
}

/// Turns off the running server. Returns `false` if there wasn't one.
pub fn stop() -> Result<bool> {
    let Some(info) = running() else {
        let _ = std::fs::remove_file(info_path());
        return Ok(false);
    };
    let pid = info.pid.to_string();
    // Unix: SIGTERM so cloudflared closes too. Windows: kill the tree (including the tunnel).
    #[cfg(unix)]
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    #[cfg(windows)]
    let status = std::process::Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            return Err(Error::Invalid(format!(
                "couldn't stop the server (pid {pid}): the signal failed ({s})"
            )));
        }
        Err(e) => {
            return Err(Error::Invalid(format!(
                "couldn't stop the server (pid {pid}): {e}"
            )));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while running().is_some() {
        if Instant::now() > deadline {
            return Err(Error::Invalid(format!(
                "the server (pid {pid}) didn't stop within 10 s"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = std::fs::remove_file(info_path());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_command() {
        let c = Connection::new(
            "https://teams.example.com",
            "bt_x",
            Some(("id.access".into(), "sec".into())),
        );
        assert!(c.public);
        assert_eq!(
            c.claude_command(),
            "claude mcp add --scope user --transport http breviteams https://teams.example.com/mcp \
             --header \"Authorization: Bearer bt_x\" --header \"CF-Access-Client-Id: id.access\" \
             --header \"CF-Access-Client-Secret: sec\""
        );
        assert_eq!(
            c.config()["mcpServers"]["breviteams"]["url"],
            "https://teams.example.com/mcp"
        );
        let plain = Connection::new("https://teams.example.com", "bt_x", None);
        assert_eq!(
            plain.codex_config(),
            "[mcp_servers.breviteams]\nurl = \"https://teams.example.com/mcp\"\n\
             http_headers = { \"Authorization\" = \"Bearer bt_x\" }"
        );
        assert_eq!(
            plain.gemini_command(),
            "gemini mcp add -s user -t http breviteams https://teams.example.com/mcp \
             -H \"Authorization: Bearer bt_x\""
        );
        let ag = &plain.antigravity_config()["mcpServers"]["breviteams"];
        assert_eq!(ag["serverUrl"], "https://teams.example.com/mcp");
        assert!(ag.get("url").is_none() && ag.get("type").is_none());
        assert_eq!(ag["headers"]["Authorization"], "Bearer bt_x");
        for local in [
            "http://127.0.0.1:7879/mcp",
            "http://[::1]:7879",
            "http://0.0.0.0:1",
            "http://localhost",
        ] {
            assert!(!Connection::new(local, "bt_x", None).public, "{local}");
        }
        assert!(Connection::new("https://localhost-teams.example.com", "bt_x", None).public);
    }

    #[test]
    fn server_connection_uses_fixed_hostname() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = crate::Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "pw",
            crate::crypto::KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        v.set_cloud_setup(Some(crate::cloudflare::CloudSetup {
            account_id: "a".into(),
            zone_id: "z".into(),
            hostname: "teams.example.com".into(),
            tunnel_id: "t".into(),
            tunnel_token: "tt".into(),
            access_app_id: None,
            service_token_id: None,
            cf_access_client_id: Some("id.access".into()),
            cf_access_client_secret: Some("sec".into()),
            local_port: 7879,
        }))
        .unwrap();
        // As `server_connection` with no server running (not this machine's real one).
        let configured = |v: &mut crate::Vault| {
            connection(
                &v.server_token().unwrap(),
                v.cloud_setup().unwrap().as_ref(),
                None,
            )
        };
        let a = configured(&mut v);
        let b = configured(&mut v);
        assert!(a.public);
        // On without a tunnel: shows the local URL, not a public one that doesn't respond.
        let token = v.server_token().unwrap();
        let cloud = v.cloud_setup().unwrap();
        let no_tunnel = ServerInfo {
            pid: 1,
            addr: "127.0.0.1:7879".parse().unwrap(),
            vault: "v".into(),
            instance: "x".into(),
            public_url: None,
            tunnel_error: None,
        };
        let c = connection(&token, cloud.as_ref(), Some(&no_tunnel));
        assert!(!c.public && c.url == "http://127.0.0.1:7879/mcp");
        assert!(!c.claude_command().contains("CF-Access"));
        assert_eq!(a.url, "https://teams.example.com/mcp");
        // Same command every time: the URL and token don't change.
        assert_eq!(a.claude_command(), b.claude_command());
        assert!(a.claude_command().contains("CF-Access-Client-Secret: sec"));
    }

    #[test]
    fn local_addr() {
        assert_eq!(
            local("0.0.0.0:7879".parse().unwrap()).to_string(),
            "127.0.0.1:7879"
        );
        assert_eq!(
            local("192.168.1.5:80".parse().unwrap()).to_string(),
            "192.168.1.5:80"
        );
    }
}
