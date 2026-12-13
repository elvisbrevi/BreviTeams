//! MCP transports: HTTP ("streamable HTTP" with JSON responses) for agents on
//! other machines, and stdio for local agents.

use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use breviteams::Scope;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::mcp::McpHandler;
use crate::oauth;

#[derive(Clone)]
pub struct AppState {
    pub handler: McpHandler,
    /// If `false`, any request with an `Origin` header is rejected
    /// (protection against DNS rebinding from browsers).
    pub allow_browser_origins: bool,
    /// Public URL (tunnel), used in the OAuth metadata.
    pub public_url: Option<String>,
    pub codes: crate::oauth::Codes,
}

pub fn router(state: AppState) -> Router {
    // The MCP endpoint answers at /mcp and at the root, for clients given the bare domain.
    let mcp = || {
        post(mcp_post)
            .get(method_not_allowed)
            .delete(method_not_allowed)
    };
    Router::new()
        .route("/mcp", mcp())
        .route("/", mcp())
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_root),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server),
        )
        .route("/register", post(oauth::register))
        .route(
            "/authorize",
            get(oauth::authorize_page).post(oauth::authorize_submit),
        )
        .route("/token", post(oauth::token))
        .route(
            "/health",
            // `instance` lets `breviteams server status` confirm it's this process.
            get(|| async {
                Json(json!({"ok": true, "name": "breviteams", "instance": breviteams::daemon::instance_id()}))
            }),
        )
        // Attachments travel in base64 inside the JSON (100 MB per message at most).
        .layer(axum::extract::DefaultBodyLimit::max(150_000_000))
        .with_state(state)
}

async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response()
}

/// The `resource_metadata` pointer lets OAuth clients (claude.ai connectors) find how to sign in.
fn unauthorized(msg: &str, resource_metadata: &str) -> Response {
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": msg}))).into_response();
    let value = format!("Bearer realm=\"breviteams\", resource_metadata=\"{resource_metadata}\"");
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&value)
            .unwrap_or_else(|_| HeaderValue::from_static("Bearer realm=\"breviteams\"")),
    );
    r
}

/// `bt_` + 32 random bytes in unpadded base64url.
const TOKEN_LEN: usize = 3 + 43;
static TOKEN_CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
) -> Result<Scope, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string());
    let Some(token) = token else {
        return Err(unauthorized(
            "missing Authorization header: Bearer <token>",
            &oauth::resource_metadata_url(state, headers, path),
        ));
    };
    // Each check re-reads and decrypts the vault: reject what can't be a token for free, and
    // check a few at a time so a flood of bad tokens can't hold the vault.
    let well_formed = token.len() == TOKEN_LEN
        && token.starts_with(breviteams::vault::TOKEN_PREFIX)
        && token[3..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !well_formed {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err(unauthorized(
            "invalid token",
            &oauth::resource_metadata_url(state, headers, path),
        ));
    }
    let _turn = TOKEN_CHECKS
        .acquire()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
    let vault = state.handler.vault.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut v = vault.lock().unwrap_or_else(|p| p.into_inner());
        v.authenticate(&token)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
    match res {
        Ok(Some(info)) => Ok(info.scope),
        Ok(None) => {
            // Slows down brute-force attempts.
            tokio::time::sleep(Duration::from_millis(500)).await;
            Err(unauthorized(
                "invalid token",
                &oauth::resource_metadata_url(state, headers, path),
            ))
        }
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()),
    }
}

async fn mcp_post(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Browsers are refused (DNS rebinding), except the connector backends of claude.ai and ChatGPT.
    let claude = headers.get(header::ORIGIN).is_some_and(|o| {
        [
            "https://claude.ai",
            "https://claude.com",
            "https://chatgpt.com",
        ]
        .iter()
        .any(|a| o == a)
    });
    if headers.contains_key(header::ORIGIN) && !claude && !state.allow_browser_origins {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "origin not allowed"})),
        )
            .into_response();
    }
    let path = if uri.path() == "/mcp" { "/mcp" } else { "" };
    let scope = match authenticate(&state, &headers, path).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("invalid JSON: {e}")}})),
            )
                .into_response()
        }
    };
    let handler = state.handler.clone();
    let out = tokio::task::spawn_blocking(move || handler.handle(msg, scope)).await;
    match out {
        Ok(Some(resp)) => Json(resp).into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Serves on `listener`, already open (so the tunnel is only created if the port was free).
pub async fn serve_http(state: AppState, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    eprintln!(
        "BreviTeams MCP listening on http://{}/mcp",
        listener.local_addr()?
    );
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            shutdown_signal().await;
            eprintln!("\nshutting down server…");
        })
        .await?;
    Ok(())
}

/// Waits for Ctrl+C or SIGTERM (what `server off` or systemd sends to stop the server),
/// so the cloudflared tunnel closes with it.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// MCP over stdio: one JSON message per line. It has full permissions because
/// the user launches it themselves on their own machine.
pub async fn serve_stdio(handler: McpHandler) -> anyhow::Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => {
                let h = handler.clone();
                tokio::task::spawn_blocking(move || h.handle(msg, Scope::ReadWrite)).await?
            }
            Err(e) => Some(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":e.to_string()}}),
            ),
        };
        if let Some(r) = resp {
            let mut s = serde_json::to_string(&r)?;
            s.push('\n');
            out.write_all(s.as_bytes()).await?;
            out.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use breviteams::{Vault, crypto::KdfParams};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn send(
        app: &Router,
        token: Option<&str>,
        origin: bool,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::post("/mcp").header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        if origin {
            req = req.header("origin", "https://evil.example");
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Raw request: returns status, `Location` header and body text.
    async fn raw(app: &Router, req: Request<Body>) -> (StatusCode, String, String) {
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let loc = resp
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        let www = resp
            .headers()
            .get("www-authenticate")
            .map(|v| v.to_str().unwrap().to_string());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).to_string();
        (
            status,
            if loc.is_empty() {
                www.unwrap_or_default()
            } else {
                loc
            },
            body,
        )
    }

    fn form(path: &str, pairs: &[(&str, &str)]) -> Request<Body> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        Request::post(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    #[tokio::test]
    async fn oauth_connector_flow() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "master-pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        let app = router(AppState {
            handler: McpHandler::new(v, false),
            allow_browser_origins: false,
            public_url: Some("https://teams.example.com".into()),
            codes: Default::default(),
        });
        let get = |p: &str| Request::get(p).body(Body::empty()).unwrap();

        // Discovery: the 401 points to the metadata, which points to this server.
        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        let r = raw(
            &app,
            Request::post("/mcp")
                .body(Body::from(list.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        assert!(r.1.contains(
            r#"resource_metadata="https://teams.example.com/.well-known/oauth-protected-resource/mcp""#
        ));
        // At the root (claude.ai keeps the bare domain if that's what was typed).
        let r = raw(
            &app,
            Request::post("/")
                .body(Body::from(list.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        assert!(r.1.ends_with(r#"/.well-known/oauth-protected-resource""#));
        let (_, _, b) = raw(&app, get("/.well-known/oauth-protected-resource")).await;
        let root: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(root["resource"], "https://teams.example.com");
        let (_, _, b) = raw(&app, get("/.well-known/oauth-protected-resource/mcp")).await;
        let prm: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(prm["resource"], "https://teams.example.com/mcp");
        let (_, _, b) = raw(&app, get("/.well-known/oauth-authorization-server")).await;
        let asm: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(asm["token_endpoint"], "https://teams.example.com/token");

        // Registration.
        let cb = "https://claude.ai/api/mcp/auth_callback";
        let reg = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"redirect_uris": [cb], "client_name": "Claude"}).to_string(),
            ))
            .unwrap();
        let (s, _, b) = raw(&app, reg).await;
        assert_eq!(s, StatusCode::CREATED);
        let client_id = serde_json::from_str::<Value>(&b).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string();
        let bad = Request::post("/register")
            .body(Body::from(
                json!({"redirect_uris": ["http://evil.example/cb"]}).to_string(),
            ))
            .unwrap();
        assert_eq!(raw(&app, bad).await.0, StatusCode::BAD_REQUEST);

        // Consent page; a redirect URI that wasn't registered gets an error page, no redirect.
        let verifier = "a-long-random-verifier-string-that-is-over-43-chars";
        let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
        let q = |redirect: &str| {
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("response_type", "code"),
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", redirect),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", "S256"),
                    ("state", "st\"<x>"),
                ])
                .finish()
        };
        let (s, _, page) = raw(&app, get(&format!("/authorize?{}", q(cb)))).await;
        assert_eq!(s, StatusCode::OK);
        assert!(page.contains("Connect claude.ai to BreviTeams"));
        assert!(page.contains("st&quot;&lt;x&gt;"), "state must be escaped");
        let evil = q("https://evil.example/cb");
        let (s, loc, _) = raw(&app, get(&format!("/authorize?{evil}"))).await;
        assert_eq!((s, loc.is_empty()), (StatusCode::BAD_REQUEST, true));

        let consent = |pw: &str, action: &str| {
            form(
                "/authorize",
                &[
                    ("response_type", "code"),
                    ("client_id", &client_id),
                    ("redirect_uri", cb),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                    ("state", "s1"),
                    ("password", pw),
                    ("access", "read"),
                    ("action", action),
                ],
            )
        };
        let (s, _, page) = raw(&app, consent("wrong", "allow")).await;
        assert_eq!(s, StatusCode::OK);
        assert!(page.contains("Wrong master password"));
        let (_, loc, _) = raw(&app, consent("", "deny")).await;
        assert!(
            loc.starts_with(cb) && loc.contains("error=access_denied") && loc.contains("state=s1")
        );
        let (s, loc, _) = raw(&app, consent("master-pw", "allow")).await;
        assert!(s.is_redirection());
        let code = url::Url::parse(&loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .to_string();

        // Exchange: a wrong verifier fails and burns the code.
        let exchange = |code: &str, verifier: &str| {
            form(
                "/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", cb),
                    ("client_id", &client_id),
                    ("code_verifier", verifier),
                ],
            )
        };
        let (s, _, _) = raw(&app, exchange(&code, "wrong-verifier")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let (s, loc, _) = raw(&app, consent("master-pw", "allow")).await;
        assert!(s.is_redirection());
        let code = url::Url::parse(&loc)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .to_string();
        let (s, _, b) = raw(&app, exchange(&code, verifier)).await;
        assert_eq!(s, StatusCode::OK);
        let tok: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(tok["scope"], "read");
        let access = tok["access_token"].as_str().unwrap();
        assert_eq!(
            raw(&app, exchange(&code, verifier)).await.0,
            StatusCode::BAD_REQUEST,
            "codes are single-use"
        );

        // The token works on /mcp with the chosen (read) scope.
        let (s, b) = send(&app, Some(access), false, list).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["result"]["tools"].as_array().unwrap().len(), 8);
        // And at the root.
        let req = Request::post("/")
            .header("authorization", format!("Bearer {access}"))
            .body(Body::from(
                json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}).to_string(),
            ))
            .unwrap();
        let (s, _, b) = raw(&app, req).await;
        assert_eq!(s, StatusCode::OK);
        assert!(b.contains("read_messages"));
    }

    #[tokio::test]
    async fn http_auth_and_tools() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        let (_, ro) = v.create_token("ro", Scope::Read).unwrap();
        let (_, rw) = v.create_token("rw", Scope::ReadWrite).unwrap();
        let handler = McpHandler::new(v, false);
        let vault = handler.vault.clone();
        let app = router(AppState {
            handler: handler.clone(),
            allow_browser_origins: false,
            public_url: None,
            codes: Default::default(),
        });

        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        assert_eq!(
            send(&app, None, false, list.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let t = std::time::Instant::now();
        assert_eq!(
            send(&app, Some("bt_bad"), false, list.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert!(
            t.elapsed() >= Duration::from_millis(500),
            "no delay on invalid token"
        );
        assert_eq!(
            send(&app, Some(&rw), true, list.clone()).await.0,
            StatusCode::FORBIDDEN
        );

        let (s, b) = send(&app, Some(&ro), false, list.clone()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["result"]["tools"].as_array().unwrap().len(), 8);
        let (_, b) = send(&app, Some(&rw), false, list).await;
        assert_eq!(b["result"]["tools"].as_array().unwrap().len(), 12);

        let notif = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert_eq!(
            send(&app, Some(&ro), false, notif).await.0,
            StatusCode::ACCEPTED
        );

        let set = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"message_style","arguments":{"changes":{"label":"Elvis"}}}});
        let (_, b) = send(&app, Some(&ro), false, set.clone()).await;
        assert_eq!(b["result"]["isError"], true, "a read token must not write");
        let (_, b) = send(&app, Some(&rw), false, set).await;
        assert_eq!(b["result"]["isError"], false);

        let get = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"message_style","arguments":{}}});
        let (_, b) = send(&app, Some(&ro), false, get.clone()).await;
        assert_eq!(b["result"]["structuredContent"]["label"], "Elvis");

        vault.lock().unwrap().revoke_token("rw").unwrap();
        assert_eq!(
            send(&app, Some(&rw), false, get.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );

        // With --allow-browser-origins, Origin is accepted.
        let open = router(AppState {
            handler,
            allow_browser_origins: true,
            public_url: None,
            codes: Default::default(),
        });
        assert_eq!(send(&open, Some(&ro), true, get).await.0, StatusCode::OK);
    }
}
