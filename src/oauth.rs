//! OAuth 2.1 for MCP clients that can't send custom headers, such as claude.ai custom
//! connectors: discovery metadata, open client registration, a consent page that asks
//! for the master password, and a code exchange that hands out a regular BreviTeams token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Bytes,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use breviteams::Scope;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::server::AppState;

/// How long an authorization code can be exchanged.
const CODE_TTL: Duration = Duration::from_secs(300);

/// Authorization codes waiting to be exchanged (in memory: they live for minutes).
#[derive(Clone, Default)]
pub struct Codes(Arc<Mutex<HashMap<String, Pending>>>);

struct Pending {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    scope: Scope,
    created: Instant,
}

impl Codes {
    fn insert(&self, p: Pending) -> String {
        let code = random();
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, p| p.created.elapsed() < CODE_TTL);
        m.insert(code.clone(), p);
        code
    }

    /// Codes are single-use: taking one removes it.
    fn take(&self, code: &str) -> Option<Pending> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.remove(code).filter(|p| p.created.elapsed() < CODE_TTL)
    }
}

/// Host of the application asking for access (shown on the consent page and used in the
/// token name), cut to keep the token name under the vault's limit.
fn redirect_host(uri: &str) -> String {
    let host = url::Url::parse(uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "connector".into());
    host.chars().take(60).collect()
}

/// One password check at a time: each one is an Argon2id run, and /authorize is public.
static PASSWORD_CHECK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn random() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    B64.encode(b)
}

/// Public base URL of this server: the tunnel's when there is one.
fn base_url(state: &AppState, headers: &HeaderMap) -> String {
    match &state.public_url {
        Some(u) => u.trim_end_matches('/').to_string(),
        None => {
            let host = headers
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("localhost");
            // Behind the user's own TLS proxy.
            let https = headers
                .get("x-forwarded-proto")
                .is_some_and(|v| v.as_bytes() == b"https");
            format!("{}://{host}", if https { "https" } else { "http" })
        }
    }
}

/// Where a client learns how to authorize (RFC 9728); sent in the 401 of `/mcp`.
/// `path` is where the MCP endpoint was reached: "/mcp", or "" at the root.
pub fn resource_metadata_url(state: &AppState, headers: &HeaderMap, path: &str) -> String {
    format!(
        "{}/.well-known/oauth-protected-resource{path}",
        base_url(state, headers)
    )
}

/// For clients given the bare domain (claude.ai keeps the URL as typed).
pub async fn protected_resource_root(State(s): State<AppState>, h: HeaderMap) -> Json<Value> {
    resource_metadata(&s, &h, "")
}

pub async fn protected_resource(State(s): State<AppState>, h: HeaderMap) -> Json<Value> {
    resource_metadata(&s, &h, "/mcp")
}

fn resource_metadata(s: &AppState, h: &HeaderMap, path: &str) -> Json<Value> {
    let base = base_url(s, h);
    Json(json!({
        "resource": format!("{base}{path}"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "resource_name": "BreviTeams",
    }))
}

pub async fn authorization_server(State(s): State<AppState>, h: HeaderMap) -> Json<Value> {
    let base = base_url(&s, &h);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

/// Redirect URIs a client may use: https anywhere, http only on this machine.
fn redirect_allowed(uri: &str) -> bool {
    let Ok(u) = url::Url::parse(uri) else {
        return false;
    };
    u.fragment().is_none()
        && uri.len() <= 512
        && match u.scheme() {
            "https" => true,
            "http" => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
            _ => false,
        }
}

/// The client id carries its redirect URIs, so registration keeps no state and survives
/// restarts. Anyone may register (RFC 7591 open registration); what protects the vault
/// is the master password on the consent page.
fn client_id_for(uris: &[String]) -> String {
    format!("btc_{}", B64.encode(json!(uris).to_string()))
}

fn client_redirects(client_id: &str) -> Option<Vec<String>> {
    let raw = B64.decode(client_id.strip_prefix("btc_")?).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Exact match, except that a loopback redirect may use any port (RFC 8252).
fn redirect_matches(registered: &[String], uri: &str) -> bool {
    let without_port = |s: &str| {
        url::Url::parse(s).ok().map(|mut u| {
            if matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
                let _ = u.set_port(None);
            }
            u.to_string()
        })
    };
    let wanted = without_port(uri);
    redirect_allowed(uri)
        && registered
            .iter()
            .any(|r| r == uri || (wanted.is_some() && without_port(r) == wanted))
}

#[derive(Deserialize)]
pub struct Registration {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
}

pub async fn register(body: Bytes) -> Response {
    let Ok(reg) = serde_json::from_slice::<Registration>(&body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "expected a JSON body",
        );
    };
    let uris = reg.redirect_uris;
    if uris.is_empty() || uris.len() > 10 || !uris.iter().all(|u| redirect_allowed(u)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must be https (or http on localhost)",
        );
    }
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id_for(&uris),
            "client_name": reg.client_name,
            "redirect_uris": uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        })),
    )
        .into_response()
}

#[derive(Deserialize, Clone)]
pub struct AuthParams {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    state: String,
}

impl AuthParams {
    /// `Err` with an error page when the redirect can't be trusted, with a redirect
    /// carrying the error otherwise.
    fn check(&self) -> Result<(), Response> {
        let trusted = client_redirects(&self.client_id)
            .is_some_and(|r| redirect_matches(&r, &self.redirect_uri));
        if !trusted {
            return Err(page(
                StatusCode::BAD_REQUEST,
                "Unknown application",
                "This sign-in link doesn't come from an application registered with BreviTeams.",
                None,
            ));
        }
        let challenge_ok =
            self.code_challenge_method == "S256" && (43..=128).contains(&self.code_challenge.len());
        if self.response_type != "code" || !challenge_ok {
            return Err(self.redirect_error("invalid_request"));
        }
        Ok(())
    }

    fn redirect(&self, pairs: &[(&str, &str)]) -> Response {
        let mut u = url::Url::parse(&self.redirect_uri).expect("checked redirect_uri");
        {
            let mut q = u.query_pairs_mut();
            for (k, v) in pairs {
                q.append_pair(k, v);
            }
            if !self.state.is_empty() {
                q.append_pair("state", &self.state);
            }
        }
        Redirect::to(u.as_str()).into_response()
    }

    fn redirect_error(&self, error: &str) -> Response {
        self.redirect(&[("error", error)])
    }

    fn client_host(&self) -> String {
        redirect_host(&self.redirect_uri)
    }
}

pub async fn authorize_page(Query(p): Query<AuthParams>) -> Response {
    if let Err(r) = p.check() {
        return r;
    }
    consent(&p, None)
}

#[derive(Deserialize)]
pub struct Consent {
    #[serde(flatten)]
    params: AuthParams,
    #[serde(default)]
    password: String,
    #[serde(default)]
    access: String,
    #[serde(default)]
    action: String,
}

pub async fn authorize_submit(State(s): State<AppState>, Form(c): Form<Consent>) -> Response {
    let p = c.params;
    if let Err(r) = p.check() {
        return r;
    }
    if c.action != "allow" {
        return p.redirect_error("access_denied");
    }
    let Ok(_turn) = PASSWORD_CHECK.try_acquire() else {
        return consent(
            &p,
            Some("Another sign-in is being checked; try again in a moment."),
        );
    };
    let password = Zeroizing::new(c.password);
    let vault = s.handler.vault.clone();
    let ok = tokio::task::spawn_blocking(move || {
        let bytes = vault
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encrypted_bytes()?;
        breviteams::vault::verify_bytes(&bytes, &password)
    })
    .await
    .is_ok_and(|r| r.is_ok());
    if !ok {
        // Slows down guessing.
        tokio::time::sleep(Duration::from_secs(1)).await;
        return consent(&p, Some("Wrong master password."));
    }
    // Anything but an explicit "write" gets read-only access.
    let scope = if c.access == "write" {
        Scope::ReadWrite
    } else {
        Scope::Read
    };
    let code = s.codes.insert(Pending {
        client_id: p.client_id.clone(),
        redirect_uri: p.redirect_uri.clone(),
        challenge: p.code_challenge.clone(),
        scope,
        created: Instant::now(),
    });
    p.redirect(&[("code", &code)])
}

#[derive(Deserialize)]
pub struct TokenRequest {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    code_verifier: String,
}

pub async fn token(State(s): State<AppState>, Form(r): Form<TokenRequest>) -> Response {
    if r.grant_type != "authorization_code" {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "only authorization_code is supported",
        );
    }
    let invalid = || oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "invalid code");
    let Some(p) = s.codes.take(&r.code) else {
        return invalid();
    };
    let verifier_ok = B64.encode(Sha256::digest(r.code_verifier.as_bytes())) == p.challenge;
    if p.client_id != r.client_id || p.redirect_uri != r.redirect_uri || !verifier_ok {
        return invalid();
    }
    let host = redirect_host(&p.redirect_uri);
    // A random suffix keeps names unique (the vault rejects duplicates).
    let name = format!("{host} connector {}", &random()[..6]);
    let vault = s.handler.vault.clone();
    let created = tokio::task::spawn_blocking(move || {
        vault
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .create_token(&name, p.scope)
    })
    .await;
    match created {
        Ok(Ok((info, plain))) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "access_token": plain,
                "token_type": "Bearer",
                "scope": if info.scope == Scope::Read { "read" } else { "read write" },
            })),
        )
            .into_response(),
        _ => oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "couldn't create the token",
        ),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn consent(p: &AuthParams, error: Option<&str>) -> Response {
    let hidden: String = [
        ("response_type", &p.response_type),
        ("client_id", &p.client_id),
        ("redirect_uri", &p.redirect_uri),
        ("code_challenge", &p.code_challenge),
        ("code_challenge_method", &p.code_challenge_method),
        ("state", &p.state),
    ]
    .iter()
    .map(|(k, v)| format!(r#"<input type="hidden" name="{k}" value="{}">"#, esc(v)))
    .collect();
    let form = format!(
        r#"<form method="post" action="authorize">{hidden}
  {error}
  <label>Master password<input type="password" name="password" autocomplete="current-password" autofocus required></label>
  <label>Access<select name="access"><option value="write">Read and send messages</option><option value="read">Read messages only</option></select></label>
  <div class="buttons"><button name="action" value="deny" formnovalidate class="secondary">Cancel</button><button name="action" value="allow">Allow</button></div>
</form>"#,
        error = error
            .map(|e| format!(r#"<p class="error">{}</p>"#, esc(e)))
            .unwrap_or_default(),
    );
    page(
        StatusCode::OK,
        &format!("Connect {} to BreviTeams", p.client_host()),
        "It will be able to read your Teams chats and channels (and send, edit and react \
         in your name, if you allow it). You can revoke it anytime with \
         `breviteams token revoke`.",
        Some(&form),
    )
}

fn page(status: StatusCode, title: &str, text: &str, form: Option<&str>) -> Response {
    let html = PAGE
        .replace("{logo}", crate::setup::LOGO_64_PNG)
        .replace("{title}", &esc(title))
        .replace("{text}", &esc(text))
        .replace("{form}", form.unwrap_or(""));
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self' https: http://localhost:* http://127.0.0.1:* http://[::1]:*; frame-ancestors 'none'",
            ),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(html),
    )
        .into_response()
}

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>BreviTeams · {title}</title>
<link rel="icon" href="data:image/png;base64,{logo}">
<style>
  :root { --bg: #ffffff; --fg: #0e0d1a; --muted: #5d5b72; --card: #f4f3fb; --line: #e4e2f1;
    --accent: #6b5cff; --accent-2: #19b6c9; --bad: #e5484d; }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #07070f; --fg: #eeedf8; --muted: #a09eb8; --card: #12111f; --line: #24223a; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
    font: 17px/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; color: var(--fg);
    background: radial-gradient(60% 50% at 50% 0%, color-mix(in srgb, var(--accent) 22%, transparent), transparent 70%) var(--bg); }
  main { width: 100%; max-width: 440px; padding: 36px 32px; border-radius: 16px;
    background: var(--card); border: 1px solid var(--line);
    box-shadow: 0 30px 80px -20px color-mix(in srgb, var(--accent) 45%, transparent); }
  .logo { display: flex; align-items: center; justify-content: center; gap: 10px;
    font-weight: 800; font-size: 18px; letter-spacing: -0.02em; margin-bottom: 22px; }
  .logo img { border-radius: 7px; }
  h1 { font-size: 24px; line-height: 1.2; letter-spacing: -0.03em; margin: 0 0 8px; text-align: center; }
  p { margin: 0 0 18px; color: var(--muted); text-align: center; font-size: 15px; }
  label { display: block; font-size: 14px; font-weight: 600; margin: 14px 0 0; }
  input, select { display: block; width: 100%; margin-top: 6px; padding: 10px 12px; font: inherit;
    color: var(--fg); background: var(--bg); border: 1px solid var(--line); border-radius: 10px; }
  .buttons { display: flex; gap: 10px; margin-top: 22px; }
  button { flex: 1; padding: 11px; font: inherit; font-weight: 700; border-radius: 10px; cursor: pointer;
    border: 0; color: #fff; background: linear-gradient(135deg, var(--accent), var(--accent-2)); }
  button.secondary { color: var(--fg); background: transparent; border: 1px solid var(--line); }
  .error { color: var(--bad); font-weight: 600; margin: 0; }
</style>
<body>
<main>
  <div class="logo"><img src="data:image/png;base64,{logo}" alt="" width="28" height="28">BreviTeams</div>
  <h1>{title}</h1>
  <p>{text}</p>
  {form}
</main>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ids_and_redirects() {
        let uris = vec!["https://claude.ai/api/mcp/auth_callback".to_string()];
        let id = client_id_for(&uris);
        assert_eq!(client_redirects(&id), Some(uris.clone()));
        assert!(client_redirects("btc_garbage").is_none());
        assert!(redirect_matches(
            &uris,
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(!redirect_matches(
            &uris,
            "https://evil.example/api/mcp/auth_callback"
        ));
        let local = vec!["http://localhost/callback".to_string()];
        assert!(redirect_matches(&local, "http://localhost:3118/callback"));
        assert!(!redirect_matches(&local, "http://localhost:3118/other"));
        assert!(!redirect_allowed("http://claude.ai/cb"));
        assert!(!redirect_allowed("javascript:alert(1)"));
    }

    #[test]
    fn escapes_html() {
        assert_eq!(esc(r#""><script>"#), "&quot;&gt;&lt;script&gt;");
    }
}
