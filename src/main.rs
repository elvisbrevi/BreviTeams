mod mcp;
mod oauth;
mod server;
mod setup;

use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use breviteams::{Scope, Vault, graph::Graph, paths, tools};
use clap::{Parser, Subcommand};
use serde_json::json;
use zeroize::Zeroizing;

/// BreviTeams: read and send Microsoft Teams messages from AI agents (MCP) and the terminal.
///
/// The master password is prompted for interactively or read from the
/// BREVITEAMS_PASSWORD environment variable.
#[derive(Parser)]
#[command(name = "breviteams", version, about, long_about = None)]
struct Cli {
    /// Path to the vault file (defaults to the user's data directory).
    #[arg(long, global = true, env = "BREVITEAMS_VAULT")]
    vault: Option<PathBuf>,

    /// JSON output (recommended for agents).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault.
    Init,
    /// Sign in to Microsoft (Teams) in a browser, on this machine or any other, with your own
    /// Entra app registration (asked for the first time, then kept in the vault).
    Login {
        /// Application (client) id of your Entra app registration (with --tenant).
        #[arg(long, env = "BREVITEAMS_CLIENT_ID", requires = "tenant")]
        client_id: Option<String>,
        /// Directory (tenant) id of your Entra app registration (with --client-id).
        #[arg(long, env = "BREVITEAMS_TENANT", requires = "client_id")]
        tenant: Option<String>,
        /// Also ask for the channel permissions that need a Microsoft 365 admin's consent
        /// (reading, editing and deleting channel messages).
        #[arg(long)]
        channels: bool,
    },
    /// Forget the Microsoft account (Microsoft keeps the consent; revoke it at
    /// https://myapplications.microsoft.com).
    Logout,
    /// Show the signed-in Microsoft account and the server.
    Status,
    /// Run a tool, the same ones agents get over MCP (`breviteams tools` lists them).
    /// Its arguments are JSON, e.g. `breviteams run list_chats '{"query": "Ana"}'`.
    Run {
        tool: String,
        /// JSON arguments (default `{}`; `-` reads them from stdin).
        #[arg(default_value = "{}")]
        args: String,
    },
    /// List the tools with their arguments.
    Tools,
    /// Manage access tokens for remote agents.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Create a token and show how to connect an agent over MCP.
    Connect {
        /// Name of the device or agent.
        name: String,
        /// Public URL of the server (defaults to the one configured with `breviteams setup`).
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
        /// Client ID of a Cloudflare Access Service Token (optional).
        #[arg(long, env = "CF_ACCESS_CLIENT_ID", requires = "cf_access_secret")]
        cf_access_id: Option<String>,
        /// Client Secret of the Cloudflare Access Service Token (optional).
        #[arg(
            long,
            env = "CF_ACCESS_CLIENT_SECRET",
            hide_env_values = true,
            requires = "cf_access_id"
        )]
        cf_access_secret: Option<String>,
    },
    /// Run the MCP server over HTTP in the foreground (for systemd); `server on` runs it in
    /// the background.
    Serve {
        #[arg(long, default_value = "127.0.0.1", env = "BREVITEAMS_HOST")]
        host: String,
        /// Local port (defaults to the one configured with `breviteams setup`, or 7879).
        #[arg(long, env = "BREVITEAMS_PORT")]
        port: Option<u16>,
        /// Accept requests with an Origin header (browser-based MCP clients).
        #[arg(long)]
        allow_browser_origins: bool,
        /// Don't start any tunnel: neither the `breviteams setup` one nor a Quick Tunnel (local only).
        /// Also applies to `server on` with BREVITEAMS_NO_TUNNEL=1.
        #[arg(long, env = "BREVITEAMS_NO_TUNNEL", value_parser = clap::builder::FalseyValueParser::new())]
        no_tunnel: bool,
    },
    /// Guided wizard: creates the vault, signs in to Microsoft and sets up Cloudflare (tunnel,
    /// DNS and Access).
    Setup(setup::SetupArgs),
    /// MCP server over stdio (for agents on this same machine).
    Mcp,
    /// Turn on, turn off or check the background MCP server.
    #[command(subcommand)]
    Server(ServerCmd),
    /// Change the master password.
    Passwd,
    /// Show the vault path.
    Where,
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Turn it on in the background with the `serve` settings (asks for the password).
    On,
    /// Turn it off.
    Off,
    /// Show whether it's on and its URL.
    Status,
    /// Show the command (and JSON config) to add the MCP server on another machine.
    Command,
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token (shown only once).
    Create {
        name: String,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
    },
    /// List tokens.
    List,
    /// Revoke a token by name or id.
    Revoke { name: String },
}

pub(crate) fn password(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("BREVITEAMS_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
        bail!("no terminal to ask for the password; set BREVITEAMS_PASSWORD");
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

pub(crate) fn new_password() -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("BREVITEAMS_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let a = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
    let b = Zeroizing::new(rpassword::prompt_password("Repeat the password: ")?);
    if *a != *b {
        bail!("the passwords don't match");
    }
    Ok(a)
}

pub(crate) fn confirm(msg: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("{msg}: use --yes to confirm in non-interactive mode");
    }
    eprint!("{msg} [y/N]: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(
        s.trim().to_lowercase().as_str(),
        "y" | "yes" | "s" | "si" | "sí"
    ))
}

pub(crate) fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn main() {
    if let Err(e) = run() {
        let cli_json = std::env::args().any(|a| a == "--json");
        if cli_json {
            print_json(&json!({"ok": false, "error": format!("{e:#}")}));
        } else {
            eprintln!("error: {e:#}");
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let path = cli.vault.clone().unwrap_or_else(paths::vault_path);
    let j = cli.json;
    let open = || -> Result<Vault> {
        if !path.exists() {
            bail!("no vault at {}; run `breviteams init`", path.display());
        }
        let pw = password("Master password: ")?;
        Ok(Vault::unlock(&path, &pw)?)
    };

    match cli.cmd {
        Cmd::Where => println!("{}", path.display()),
        Cmd::Init => {
            if path.exists() {
                bail!("a vault already exists at {}", path.display());
            }
            let pw = new_password()?;
            Vault::init(&path, &pw)?;
            if j {
                print_json(&json!({"ok": true, "path": path}));
            } else {
                println!("Vault created at {}", path.display());
            }
        }
        Cmd::Login {
            client_id,
            tenant,
            channels,
        } => {
            let mut v = open()?;
            let app = setup::entra_app(&mut v, client_id.zip(tenant))?;
            let session = setup::microsoft_login(&breviteams::graph::Login::start(&app, channels))?;
            let shown = json!({"ok": true, "name": session.name, "upn": session.upn, "scopes": session.scopes});
            v.sign_in(app, session)?;
            if j {
                print_json(&shown);
            } else {
                println!(
                    "Signed in as {} ({}).",
                    shown["name"].as_str().unwrap_or_default(),
                    shown["upn"].as_str().unwrap_or_default()
                );
            }
        }
        Cmd::Logout => {
            open()?.set_microsoft(None)?;
            if j {
                print_json(&json!({"ok": true}));
            } else {
                println!(
                    "Signed out. Microsoft keeps the consent until you revoke it at https://myapplications.microsoft.com"
                );
            }
        }
        Cmd::Status => {
            let mut v = open()?;
            let account = v.microsoft()?.map(
                |m| json!({"name": m.name, "upn": m.upn, "tenant": m.tenant, "scopes": m.scopes}),
            );
            let app = v.entra_app()?;
            let server = breviteams::daemon::running();
            if j {
                print_json(&json!({"entra_app": app, "microsoft": account, "server": server}));
            } else {
                match &app {
                    Some(a) => println!("Entra app: {} (tenant {})", a.client_id, a.tenant),
                    None => println!("Entra app: not configured (`breviteams login`)"),
                }
                match account {
                    Some(a) => println!(
                        "Microsoft: {} ({})\nScopes: {}",
                        a["name"].as_str().unwrap_or_default(),
                        a["upn"].as_str().unwrap_or_default(),
                        a["scopes"].as_str().unwrap_or_default()
                    ),
                    None => println!("Microsoft: not signed in (`breviteams login`)"),
                }
                match server {
                    Some(s) => println!(
                        "Server: on, {}",
                        s.public_url
                            .as_deref()
                            .map(|u| format!("{u}/mcp"))
                            .unwrap_or_else(|| breviteams::daemon::local_url(s.addr))
                    ),
                    None => println!("Server: off (`breviteams server on`)"),
                }
            }
        }
        Cmd::Run { tool, args } => {
            let args = if args == "-" {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)?;
                s
            } else {
                args
            };
            let args: serde_json::Value =
                serde_json::from_str(&args).context("the arguments are JSON")?;
            let graph = Graph::new(std::sync::Arc::new(std::sync::Mutex::new(open()?)));
            let cx = tools::Context {
                local: true,
                can_write: true,
            };
            let out = tools::call(&graph, &tool, &args, cx)?;
            print_json(&out.value);
            if let Some((name, _, bytes)) = out.file {
                let dest = std::path::Path::new(&name)
                    .file_name()
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| "download".into());
                if dest.exists() {
                    bail!("{} already exists; nothing was written", dest.display());
                }
                std::fs::write(&dest, bytes)?;
                eprintln!("Saved {}", dest.display());
            }
        }
        Cmd::Tools => {
            let list = tools::definitions(true);
            if j {
                print_json(&json!(list));
            } else {
                for t in list {
                    println!(
                        "{:<18} {}",
                        t["name"].as_str().unwrap_or_default(),
                        t["description"].as_str().unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Token(t) => {
            let mut v = open()?;
            match t {
                TokenCmd::Create { name, scope } => {
                    let (info, plain) = v.create_token(&name, scope)?;
                    if j {
                        print_json(&json!({"ok": true, "token": plain, "info": info}));
                    } else {
                        println!(
                            "Token '{}' ({}) created. Save it, it won't be shown again:\n\n  {plain}\n",
                            info.name, info.scope
                        );
                    }
                }
                TokenCmd::List => {
                    let list = v.list_tokens()?;
                    if j {
                        print_json(&json!(list));
                    } else if list.is_empty() {
                        println!("(no tokens)");
                    } else {
                        for t in list {
                            println!(
                                "{:<12}  {:<20}  {:<10}  {}",
                                t.id,
                                t.name,
                                t.scope.to_string(),
                                t.created_at.to_rfc3339()
                            );
                        }
                    }
                }
                TokenCmd::Revoke { name } => {
                    let t = v.revoke_token(&name)?;
                    if j {
                        print_json(&json!({"ok": true, "revoked": t}));
                    } else {
                        println!("Token '{}' revoked", t.name);
                    }
                }
            }
        }
        Cmd::Connect {
            name,
            url,
            scope,
            cf_access_id,
            cf_access_secret,
        } => {
            let mut v = open()?;
            let cloud = v.cloud_setup()?;
            let cf = match (cf_access_id, cf_access_secret) {
                (Some(i), Some(s)) => Some((i, s)),
                _ => cloud.as_ref().and_then(|c| c.cf_access()),
            };
            let (info, plain) = v.create_token(&name, scope)?;
            // Without --url, use the server's (running or configured), like `server command`.
            let conn = match url {
                Some(url) => breviteams::daemon::Connection::new(&url, &plain, cf),
                None => breviteams::daemon::connection(
                    &plain,
                    cloud.as_ref(),
                    breviteams::daemon::running().as_ref(),
                ),
            };
            setup::print_connection(&conn, Some((&info, &plain)), j)?;
        }
        Cmd::Setup(args) => setup::run(args, &path, j)?,
        Cmd::Serve {
            host,
            port,
            allow_browser_origins,
            no_tunnel,
        } => {
            let mut v = open()?;
            let cloud = v.cloud_setup()?;
            let port = port
                .or(cloud.as_ref().map(|c| c.local_port))
                .unwrap_or(7879);
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .context("invalid host/port")?;
            if !addr.ip().is_loopback() {
                eprintln!(
                    "Warning: listening on {addr} without TLS. Use it inside a trusted network or behind Cloudflare Tunnel."
                );
            }
            let rt = tokio::runtime::Runtime::new()?;
            // Port first: if it's taken, no tunnel is wasted (Cloudflare rate-limits them).
            let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
            let local = breviteams::daemon::local_url(listener.local_addr()?);
            let mut closed = None;
            let (_tunnel, public_url, tunnel_error) = match (no_tunnel, cloud) {
                (false, Some(cloud)) => (
                    Some(setup::start_tunnel(&cloud)?),
                    Some(cloud.public_url()),
                    None,
                ),
                // No domain: Quick Tunnel. If it fails, the server is still available locally.
                (false, None) => match setup::start_quick_tunnel(&local) {
                    Ok((t, url, c)) => {
                        closed = Some(c);
                        (Some(t), Some(url), None)
                    }
                    Err(e) => {
                        eprintln!("Warning: no public tunnel ({e:#}); serving locally only.");
                        (None, None, Some(format!("{e:#}")))
                    }
                },
                (true, _) => (None, None, None),
            };
            let oauth_url = public_url.clone();
            let announced =
                std::sync::Arc::new(std::sync::Mutex::new(breviteams::daemon::announce(
                    listener.local_addr()?,
                    &path,
                    public_url,
                    tunnel_error,
                )?));
            // If the Quick Tunnel goes down, its URL won't come back: stop announcing it.
            if let Some(closed) = closed {
                let announced = announced.clone();
                std::thread::spawn(move || {
                    if let Ok(reason) = closed.recv() {
                        eprintln!("Warning: the Quick Tunnel closed ({reason}).");
                        let _ = announced.lock().unwrap_or_else(|p| p.into_inner()).set_tunnel(
                            None,
                            Some(format!(
                                "the temporary tunnel closed ({reason}); turn the server off and on again to get a new URL"
                            )),
                        );
                    }
                });
            }
            let state = server::AppState {
                handler: mcp::McpHandler::new(v, false),
                allow_browser_origins,
                public_url: oauth_url,
                codes: Default::default(),
            };
            rt.block_on(server::serve_http(state, listener))?;
        }
        Cmd::Mcp => {
            let v = open()?;
            tokio::runtime::Runtime::new()?
                .block_on(server::serve_stdio(mcp::McpHandler::new(v, true)))?;
        }
        Cmd::Server(c) => server_cmd(c, &path, j)?,
        Cmd::Passwd => {
            if !path.exists() {
                bail!("no vault at {}; run `breviteams init`", path.display());
            }
            let old = password("Current password: ")?;
            let mut v = Vault::unlock(&path, &old)?;
            let new = new_password_interactive()?;
            v.change_password(&old, &new)?;
            println!("Password changed");
        }
    }
    Ok(())
}

fn server_cmd(cmd: ServerCmd, path: &std::path::Path, j: bool) -> Result<()> {
    use breviteams::daemon;
    let unlock = || -> Result<Vault> {
        if !path.exists() {
            bail!("no vault at {}; run `breviteams init`", path.display());
        }
        let pw = password("Master password: ")?;
        Ok(Vault::unlock(path, &pw)?)
    };
    let report = |info: Option<&daemon::ServerInfo>| {
        if j {
            print_json(&json!({
                "running": info.is_some(),
                "url": info.map(|i| i.url()),
                "pid": info.map(|i| i.pid),
            }));
        } else {
            match info {
                Some(i) => {
                    println!("MCP server on at {} (pid {})", i.url(), i.pid);
                    println!("Command for remote machines: `breviteams server command`");
                }
                None => println!("MCP server off (turn it on with `breviteams server on`)"),
            }
        }
    };
    match cmd {
        ServerCmd::Status => report(daemon::running().as_ref()),
        ServerCmd::Off => {
            daemon::stop()?;
            report(None);
        }
        ServerCmd::Command => {
            let mut v = unlock()?;
            let conn = daemon::server_connection(&mut v)?;
            setup::print_connection(&conn, None, j)?;
            if !j && daemon::running().is_none() {
                println!("The server is off: turn it on with `breviteams server on`.");
            }
        }
        ServerCmd::On => {
            let running = daemon::running();
            if let Some(info) = &running {
                if !daemon::serves(info, path) {
                    bail!(
                        "a server is already on for another vault ({}); turn it off with `breviteams server off`",
                        info.vault.display()
                    );
                }
                // With no way to ask for the password (scripts, systemd), just confirm the state.
                if std::env::var_os("BREVITEAMS_PASSWORD").is_none()
                    && !std::io::stdin().is_terminal()
                {
                    report(Some(info));
                    return Ok(());
                }
            }
            if !path.exists() {
                bail!("no vault at {}; run `breviteams init`", path.display());
            }
            let pw = password("Master password: ")?;
            // Token and config before turning on: after that nothing can fail.
            let mut v = Vault::unlock(path, &pw)?;
            let token = v.server_token()?;
            let cloud = v.cloud_setup()?;
            drop(v);
            let info = match running {
                Some(info) => info,
                None => start_server(path, &pw)?,
            };
            let conn = daemon::connection(&token, cloud.as_ref(), Some(&info));
            // With a domain configured, the server must be using its fixed URL.
            let restart = cloud
                .as_ref()
                .is_some_and(|c| info.public_url.as_deref() != Some(c.public_url().as_str()));
            if j {
                print_json(&json!({
                    "running": true,
                    "url": conn.url,
                    "public": conn.public,
                    "pid": info.pid,
                    "command": conn.claude_command(),
                    "codex": conn.codex_config(),
                    "gemini": conn.gemini_command(),
                    "antigravity": conn.antigravity_config(),
                    "config": conn.config(),
                    "restart_needed": restart,
                }));
                return Ok(());
            }
            println!("MCP server on (pid {}).", info.pid);
            if restart {
                println!(
                    "\nWarning: it was turned on before your domain was set up. To use the fixed URL:\n  \
                     breviteams server off && breviteams server on"
                );
            }
            setup::print_connection(&conn, None, false)?;
            println!("See it again anytime with `breviteams server command`.");
        }
    }
    Ok(())
}

/// Launches `breviteams serve` in the background and waits for it to respond.
fn start_server(path: &std::path::Path, pw: &str) -> Result<breviteams::daemon::ServerInfo> {
    use breviteams::daemon;
    std::fs::create_dir_all(paths::home_dir())?;
    let log = std::fs::File::create(daemon::log_path())?;
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .arg("--vault")
        .arg(path)
        .arg("serve")
        .env("BREVITEAMS_PASSWORD", pw)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log);
    // Detached from this terminal: stays on after it's closed.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut child, 0);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut child, 0x0000_0008 | 0x0000_0200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    let mut child = child
        .spawn()
        .context("couldn't launch `breviteams serve`")?;
    // The tunnel may take a while to download cloudflared the first time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(info) = daemon::running() {
            return Ok(info);
        }
        if std::time::Instant::now() > deadline {
            // Don't kill it: that could orphan cloudflared. It's still starting.
            bail!(
                "the server still isn't responding after 120 s; it's still starting (check `breviteams server status` or {})",
                daemon::log_path().display()
            );
        }
        if child.try_wait()?.is_some() {
            let log = std::fs::read_to_string(daemon::log_path()).unwrap_or_default();
            let last = log.lines().rev().find(|l| !l.trim().is_empty());
            bail!(
                "the server didn't start: {}",
                last.unwrap_or("no details (check serve.log)")
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

fn new_password_interactive() -> Result<Zeroizing<String>> {
    let a = match std::env::var("BREVITEAMS_NEW_PASSWORD") {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            let a = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
            let b = Zeroizing::new(rpassword::prompt_password("Repeat the password: ")?);
            if *a != *b {
                bail!("the passwords don't match");
            }
            a
        }
    };
    Ok(a)
}
