//! Finds or downloads `cloudflared`, the Cloudflare Tunnel connector.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};

const LATEST: &str = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}

/// Where BreviTeams keeps its own copy of cloudflared.
pub fn managed_path() -> PathBuf {
    crate::paths::home_dir().join("bin").join(exe_name())
}

fn works(p: &Path) -> bool {
    Command::new(p)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Looks for cloudflared: the managed copy first, then the PATH.
pub fn find() -> Option<PathBuf> {
    let managed = managed_path();
    if managed.exists() && works(&managed) {
        return Some(managed);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(exe_name()))
        .find(|p| p.exists() && works(p))
}

fn asset() -> Result<(&'static str, bool)> {
    let a = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => ("cloudflared-linux-amd64", false),
        ("linux", "aarch64") => ("cloudflared-linux-arm64", false),
        ("linux", "arm") => ("cloudflared-linux-arm", false),
        ("macos", "x86_64") => ("cloudflared-darwin-amd64.tgz", true),
        ("macos", "aarch64") => ("cloudflared-darwin-arm64.tgz", true),
        ("windows", "x86_64") => ("cloudflared-windows-amd64.exe", false),
        (os, arch) => {
            return Err(Error::Cloud(format!(
                "no automatic cloudflared download for {os}/{arch}; install it manually"
            )));
        }
    };
    Ok(a)
}

/// Returns cloudflared, downloading it if needed.
pub fn ensure() -> Result<PathBuf> {
    if let Some(p) = find() {
        return Ok(p);
    }
    let (name, tgz) = asset()?;
    let dest = managed_path();
    std::fs::create_dir_all(dest.parent().expect("has parent"))?;
    let agent = crate::http_agent(Duration::from_secs(300), true);
    let dl_err = |e: ureq::Error| Error::Cloud(format!("downloading cloudflared: {e}"));
    let release = agent
        .get(LATEST)
        .call()
        .map_err(dl_err)?
        .body_mut()
        .read_to_string()
        .map_err(dl_err)?;
    let release: serde_json::Value = serde_json::from_str(&release)
        .map_err(|e| Error::Cloud(format!("GitHub response: {e}")))?;
    let a = release["assets"]
        .as_array()
        .and_then(|l| l.iter().find(|a| a["name"] == name))
        .ok_or_else(|| {
            Error::Cloud(format!(
                "the latest cloudflared release doesn't include {name}"
            ))
        })?;
    let (Some(url), Some(digest)) = (a["browser_download_url"].as_str(), a["digest"].as_str())
    else {
        return Err(Error::Cloud(format!(
            "GitHub doesn't publish a SHA-256 checksum for {name}"
        )));
    };
    let bytes = agent
        .get(url)
        .call()
        .map_err(dl_err)?
        .body_mut()
        .with_config()
        .limit(200 * 1024 * 1024)
        .read_to_vec()
        .map_err(dl_err)?;
    verify_digest(&bytes, digest)?;
    if tgz {
        let tmp = dest.with_extension("tgz");
        std::fs::write(&tmp, &bytes)?;
        let st = Command::new("tar")
            .arg("-xzf")
            .arg(&tmp)
            .arg("-C")
            .arg(dest.parent().expect("has parent"))
            .status()?;
        let _ = std::fs::remove_file(&tmp);
        if !st.success() {
            return Err(Error::Cloud("couldn't extract cloudflared".into()));
        }
    } else {
        std::fs::write(&dest, &bytes)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
    }
    if !works(&dest) {
        return Err(Error::Cloud(
            "cloudflared was downloaded but can't be run".into(),
        ));
    }
    Ok(dest)
}

/// Checks against the `digest` GitHub publishes for each asset ("sha256:<hex>").
fn verify_digest(bytes: &[u8], digest: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let got = format!("{:x}", Sha256::digest(bytes));
    match digest.strip_prefix("sha256:") {
        Some(want) if want.eq_ignore_ascii_case(&got) => Ok(()),
        _ => Err(Error::Cloud(format!(
            "cloudflared's SHA-256 checksum doesn't match (expected {digest}, got sha256:{got}); not installed"
        ))),
    }
}

/// Command that runs the tunnel. The token goes in an environment variable so
/// it doesn't show up in the process list.
pub fn run_command(bin: &Path, tunnel_token: &str) -> Command {
    let mut c = Command::new(bin);
    c.args(["tunnel", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN", tunnel_token);
    c
}

/// Quick Tunnel: exposes `local_url` at a public trycloudflare.com URL with no account or
/// domain. The URL changes on every launch.
pub fn quick_command(bin: &Path, local_url: &str) -> Result<Command> {
    // Empty config: a ~/.cloudflared/config.yml from another tunnel makes the Quick Tunnel fail.
    let empty = crate::paths::home_dir().join("cloudflared-quick.yml");
    std::fs::create_dir_all(crate::paths::home_dir())?;
    std::fs::write(&empty, "")?;
    let mut c = Command::new(bin);
    c.arg("tunnel")
        .arg("--config")
        .arg(&empty)
        .args(["--no-autoupdate", "--url", local_url]);
    Ok(c)
}

/// Extracts the public URL from a Quick Tunnel log line.
pub fn quick_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let url: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-'))
        .collect();
    is_quick_url(&url).then_some(url)
}

/// Is this a Quick Tunnel URL (changes every time it's turned on)?
pub fn is_quick_url(url: &str) -> bool {
    url.split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .is_some_and(|h| h.ends_with(".trycloudflare.com"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_tunnel_url() {
        let line = "2026-12-09T01:00:00Z INF |  https://red-cat-blue.trycloudflare.com                    |";
        assert_eq!(
            quick_url(line).as_deref(),
            Some("https://red-cat-blue.trycloudflare.com")
        );
        assert_eq!(
            quick_url("INF Requesting new quick Tunnel on trycloudflare.com..."),
            None
        );
        assert_eq!(
            quick_url("see https://www.cloudflare.com/website-terms/"),
            None
        );
        assert!(!is_quick_url("https://teams.example.com"));
    }

    #[test]
    fn digest() {
        let ok = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(verify_digest(b"hello", ok).is_ok());
        assert!(verify_digest(b"hellO", ok).is_err());
        assert!(verify_digest(b"hello", "md5:abc").is_err());
    }
}
