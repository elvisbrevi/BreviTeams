//! `breviteams server on|status|off` with the real binary: the server stays in the background,
//! responds over HTTP and turns off.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output};

/// Turns off the server even if an assertion fails, so no stray processes are left behind.
struct Off<'a>(&'a Path, u16);

impl Drop for Off<'_> {
    fn drop(&mut self) {
        let _ = breviteams(self.0, self.1, &["server", "off"]);
    }
}

fn health(port: u16) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    r
}

fn breviteams(home: &Path, port: u16, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_breviteams"))
        .args(args)
        .env("BREVITEAMS_HOME", home)
        .env_remove("BREVITEAMS_VAULT")
        .env("BREVITEAMS_PASSWORD", "test-password")
        .env("BREVITEAMS_PORT", port.to_string())
        .env("BREVITEAMS_NO_TUNNEL", "1")
        .output()
        .unwrap()
}

fn json(out: Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn server_on_status_off() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(breviteams(h, port, &["init"]).status.success());

    assert_eq!(
        json(breviteams(h, port, &["--json", "server", "status"]))["running"],
        false
    );
    let _off = Off(h, port);
    let on = json(breviteams(h, port, &["--json", "server", "on"]));
    assert_eq!(on["running"], true);
    assert_eq!(on["url"], format!("http://127.0.0.1:{port}/mcp"));
    // The command for the remote machine is always the same.
    let cmd = json(breviteams(h, port, &["--json", "server", "command"]));
    assert_eq!(cmd["command"], on["command"]);
    assert!(
        on["command"]
            .as_str()
            .unwrap()
            .contains("Authorization: Bearer bt_")
    );

    // Turning it on again doesn't launch another process.
    let again = json(breviteams(h, port, &["--json", "server", "on"]));
    assert_eq!(again["pid"], on["pid"]);

    // Responds over HTTP (what a remote agent uses, with nothing installed).
    let r = health(port);
    assert!(
        r.starts_with("HTTP/1.0 200") && r.contains("\"breviteams\""),
        "{r}"
    );

    // Another vault doesn't reuse the running server.
    let other = h.join("other.btv");
    let other = other.to_str().unwrap();
    assert!(
        breviteams(h, port, &["--vault", other, "init"])
            .status
            .success()
    );
    let out = breviteams(h, port, &["--vault", other, "server", "on"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("another vault"));

    assert_eq!(
        json(breviteams(h, port, &["--json", "server", "off"]))["running"],
        false
    );
    assert_eq!(
        json(breviteams(h, port, &["--json", "server", "status"]))["running"],
        false
    );
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}
