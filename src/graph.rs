//! Microsoft Graph as the signed-in user: the sign-in (authorization code with PKCE, as a
//! public client: no secret), the refresh of its access token and the HTTP calls.
//!
//! Only delegated permissions: BreviTeams reads and writes exactly what the user could in
//! Teams, and Graph checks it on every call.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::MsSession;
use crate::vault::Vault;

/// BreviTeams' public Entra application (multi-tenant, no secret). `--client-id` uses another.
pub const CLIENT_ID: &str = "00000000-0000-0000-0000-000000000000";
/// Any work or school account; `--tenant` narrows it to one directory.
pub const TENANT: &str = "organizations";
/// Delegated permissions any user can consent to.
pub const SCOPES: &str = "offline_access User.Read User.ReadBasic.All Chat.ReadWrite \
ChannelMessage.Send Team.ReadBasic.All Channel.ReadBasic.All Files.ReadWrite.All";
/// Reading channel messages and editing or deleting your own there: a tenant admin must
/// consent to these (`breviteams login --channels`).
pub const CHANNEL_SCOPES: &str = "ChannelMessage.Read.All ChannelMessage.ReadWrite";
/// Loopback port the browser comes back to after signing in.
pub const LOGIN_PORT: u16 = 7880;
const LOGIN: &str = "https://login.microsoftonline.com";
const GRAPH: &str = "https://graph.microsoft.com/v1.0";

fn login_base() -> String {
    std::env::var("BREVITEAMS_LOGIN_API").unwrap_or_else(|_| LOGIN.into())
}

/// Graph's base URL (`BREVITEAMS_GRAPH_API` for tests). The access token is only ever sent here.
pub fn graph_base() -> String {
    std::env::var("BREVITEAMS_GRAPH_API").unwrap_or_else(|_| GRAPH.into())
}

fn random() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    B64URL.encode(b)
}

/// A browser sign-in to Microsoft. The browser comes back to `http://localhost:<port>`: Entra
/// accepts any port on the loopback for public clients.
pub struct Login {
    /// Link the user opens to sign in.
    pub url: String,
    pub redirect: String,
    state: String,
    verifier: Zeroizing<String>,
    client_id: String,
    tenant: String,
    scopes: String,
}

impl Login {
    /// A sign-in to BreviTeams' app (or `client_id`'s), with the channel permissions that
    /// need an admin's consent if `channels`.
    pub fn start(client_id: Option<&str>, tenant: Option<&str>, channels: bool) -> Self {
        let scopes = if channels {
            format!("{SCOPES} {CHANNEL_SCOPES}")
        } else {
            SCOPES.to_string()
        };
        Self::new(
            client_id.unwrap_or(CLIENT_ID),
            tenant.unwrap_or(TENANT),
            &scopes,
            LOGIN_PORT,
        )
    }

    pub fn new(client_id: &str, tenant: &str, scopes: &str, port: u16) -> Self {
        let (state, verifier) = (random(), Zeroizing::new(random()));
        let redirect = format!("http://localhost:{port}");
        let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
        let mut u = url::Url::parse(&format!("{}/{tenant}/oauth2/v2.0/authorize", login_base()))
            .expect("fixed url");
        u.query_pairs_mut()
            .append_pair("client_id", client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &redirect)
            .append_pair("response_mode", "query")
            .append_pair("scope", scopes)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("prompt", "select_account");
        Self {
            url: u.to_string(),
            redirect,
            state,
            verifier,
            client_id: client_id.into(),
            tenant: tenant.into(),
            scopes: scopes.into(),
        }
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    /// The code in the address the browser came back to (full URL or just its path).
    fn code(&self, redirect: &str) -> Result<String> {
        let u = url::Url::parse(&self.redirect)
            .and_then(|base| base.join(redirect.trim()))
            .map_err(|e| Error::Login(e.to_string()))?;
        let q: std::collections::HashMap<_, _> = u.query_pairs().collect();
        if let Some(e) = q.get("error") {
            let why = q.get("error_description").unwrap_or(e);
            return Err(Error::Login(format!("not authorized: {why}")));
        }
        if q.get("state").map(|s| s.as_ref()) != Some(self.state.as_str()) {
            return Err(Error::Login(
                "that address isn't from this sign-in; run `breviteams login` again".into(),
            ));
        }
        q.get("code")
            .map(|c| c.to_string())
            .ok_or_else(|| Error::Login("the address has no sign-in code".into()))
    }

    /// Exchanges the address the browser came back to for the signed-in account.
    pub fn finish(&self, redirect: &str) -> Result<MsSession> {
        let code = self.code(redirect)?;
        let tokens = token_request(
            &self.tenant,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.client_id),
                ("code", &code),
                ("redirect_uri", &self.redirect),
                ("code_verifier", &self.verifier),
                ("scope", &self.scopes),
            ],
        )?;
        let me = Graph::get_with(&tokens.access, &format!("{}/me", graph_base()))?;
        Ok(MsSession {
            client_id: self.client_id.clone(),
            tenant: self.tenant.clone(),
            refresh_token: tokens.refresh.to_string(),
            user_id: str_field(&me, "id")?,
            name: me["displayName"].as_str().unwrap_or_default().into(),
            upn: me["userPrincipalName"].as_str().unwrap_or_default().into(),
            scopes: tokens.scopes,
        })
    }
}

fn str_field(v: &Value, k: &str) -> Result<String> {
    v[k].as_str()
        .map(str::to_string)
        .ok_or_else(|| Error::Login(format!("Microsoft's answer has no {k}")))
}

struct Tokens {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    expires_in: u64,
    scopes: String,
}

fn token_request(tenant: &str, form: &[(&str, &str)]) -> Result<Tokens> {
    let url = format!("{}/{tenant}/oauth2/v2.0/token", login_base());
    let mut resp = crate::http_agent(Duration::from_secs(30), false)
        .post(&url)
        .send_form(form.iter().copied())
        .map_err(|e| Error::Login(e.to_string()))?;
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| Error::Login(e.to_string()))?;
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    match (v["access_token"].as_str(), v["refresh_token"].as_str()) {
        (Some(a), Some(r)) => Ok(Tokens {
            access: Zeroizing::new(a.into()),
            refresh: Zeroizing::new(r.into()),
            expires_in: v["expires_in"].as_u64().unwrap_or(3600),
            scopes: v["scope"].as_str().unwrap_or_default().into(),
        }),
        _ => Err(Error::Login(
            v["error_description"]
                .as_str()
                .map(|d| d.lines().next().unwrap_or(d).to_string())
                .unwrap_or_else(|| text.chars().take(200).collect()),
        )),
    }
}

/// A file's bytes and its content type, as Graph answered.
pub struct Download {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// Microsoft Graph as the account signed in to the vault.
pub struct Graph {
    vault: Arc<Mutex<Vault>>,
    base: String,
    agent: ureq::Agent,
    /// The access token, the account it belongs to and when it expires.
    token: Mutex<Option<(String, Zeroizing<String>, Instant)>>,
}

impl Graph {
    pub fn new(vault: Arc<Mutex<Vault>>) -> Self {
        Self {
            vault,
            base: graph_base(),
            agent: crate::http_agent(Duration::from_secs(120), false),
            token: Mutex::new(None),
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn lock_vault(&self) -> std::sync::MutexGuard<'_, Vault> {
        self.vault.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The signed-in account.
    pub fn session(&self) -> Result<MsSession> {
        self.lock_vault().microsoft()?.ok_or(Error::SignedOut)
    }

    /// The saved default style of Markdown messages.
    pub fn style(&self) -> Result<Option<Value>> {
        self.lock_vault().style()
    }

    pub fn set_style(&self, style: Option<Value>) -> Result<()> {
        self.lock_vault().set_style(style)
    }

    /// A valid access token, refreshed (and the rotated refresh token saved) when needed.
    fn access_token(&self) -> Result<Zeroizing<String>> {
        let session = self.session()?;
        let mut cached = self.token.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((user, token, until)) = cached.as_ref()
            && *user == session.user_id
            && Instant::now() < *until
        {
            return Ok(token.clone());
        }
        let tokens = token_request(
            &session.tenant,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &session.client_id),
                ("refresh_token", &session.refresh_token),
                ("scope", &session.scopes),
            ],
        )
        .map_err(|e| {
            Error::Login(format!(
                "{e}; sign in again with `breviteams login` on the server"
            ))
        })?;
        self.lock_vault()
            .rotate_refresh_token(&session.user_id, &tokens.refresh)?;
        // Renewed five minutes early, so a long call never runs out mid-way.
        let until = Instant::now() + Duration::from_secs(tokens.expires_in.saturating_sub(300));
        *cached = Some((session.user_id, tokens.access.clone(), until));
        Ok(tokens.access)
    }

    /// The URL for `path` (relative to Graph, or a full Graph URL such as a `@odata.nextLink`).
    /// Anything outside Graph is refused: the token must never leave it.
    pub fn url(&self, path: &str) -> Result<String> {
        if path.starts_with("https://") || path.starts_with("http://") {
            let base = format!("{}/", self.base);
            if path.starts_with(&base) && !path.contains("/../") {
                return Ok(path.to_string());
            }
            return Err(Error::Invalid(format!("not a Microsoft Graph URL: {path}")));
        }
        Ok(format!("{}/{}", self.base, path.trim_start_matches('/')))
    }

    /// Calls Graph with JSON in and out; `Null` for an empty answer (204).
    pub fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        self.send(
            method,
            path,
            &[],
            body.map(|b| (b.to_string().into_bytes(), "application/json")),
        )
        .and_then(|r| r.json(path))
    }

    /// GET with extra headers (e.g. `ConsistencyLevel` for `$search`).
    pub fn get_with_headers(&self, path: &str, headers: &[(&str, &str)]) -> Result<Value> {
        self.send("GET", path, headers, None)
            .and_then(|r| r.json(path))
    }

    /// Uploads `bytes` (PUT) and returns Graph's JSON answer.
    pub fn put_bytes(&self, path: &str, bytes: Vec<u8>, content_type: &str) -> Result<Value> {
        self.send("PUT", path, &[], Some((bytes, content_type)))
            .and_then(|r| r.json(path))
    }

    /// Downloads a Graph resource, refusing more than `max` bytes.
    pub fn download(&self, path: &str, max: u64) -> Result<Download> {
        let r = self.send("GET", path, &[], None)?;
        if r.bytes.len() as u64 > max {
            return Err(Error::Invalid(format!(
                "the file is larger than {} MB",
                max / 1_000_000
            )));
        }
        Ok(Download {
            bytes: r.bytes,
            content_type: r.content_type,
        })
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<(Vec<u8>, &str)>,
    ) -> Result<Answer> {
        let url = self.url(path)?;
        let auth = format!("Bearer {}", self.access_token()?.as_str());
        let resp = match (method, body) {
            ("GET", _) => {
                let mut r = self.agent.get(&url).header("Authorization", &auth);
                for (k, v) in headers {
                    r = r.header(*k, *v);
                }
                r.call()
            }
            ("DELETE", _) => self
                .agent
                .delete(&url)
                .header("Authorization", &auth)
                .call(),
            (m, body) => {
                let (bytes, ct) = body.unwrap_or_else(|| (b"{}".to_vec(), "application/json"));
                let r = match m {
                    "POST" => self.agent.post(&url),
                    "PATCH" => self.agent.patch(&url),
                    "PUT" => self.agent.put(&url),
                    _ => return Err(Error::Invalid(format!("unsupported method {m}"))),
                };
                r.header("Authorization", &auth)
                    .header("Content-Type", ct)
                    .send(&bytes[..])
            }
        };
        Answer::read(resp.map_err(|e| Error::Graph {
            status: 0,
            path: short(path),
            message: e.to_string(),
        })?)
    }

    /// One GET with an access token already in hand (the sign-in's `/me`).
    fn get_with(token: &str, url: &str) -> Result<Value> {
        let resp = crate::http_agent(Duration::from_secs(30), false)
            .get(url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .map_err(|e| Error::Login(e.to_string()))?;
        Answer::read(resp)?.json(url)
    }
}

/// The path without its query, for error messages.
fn short(path: &str) -> String {
    path.split('?').next().unwrap_or(path).to_string()
}

struct Answer {
    status: u16,
    content_type: String,
    bytes: Vec<u8>,
}

impl Answer {
    fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<Self> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(110_000_000)
            .read_to_vec()
            .map_err(|e| Error::Graph {
                status,
                path: String::new(),
                message: e.to_string(),
            })?;
        Ok(Self {
            status,
            content_type,
            bytes,
        })
    }

    fn json(self, path: &str) -> Result<Value> {
        let v: Value = if self.bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&self.bytes).unwrap_or(Value::Null)
        };
        if (200..300).contains(&self.status) {
            return Ok(v);
        }
        let message = match (v["error"]["code"].as_str(), v["error"]["message"].as_str()) {
            (Some(c), Some(m)) => format!("{c}: {m}"),
            (_, Some(m)) => m.to_string(),
            _ => String::from_utf8_lossy(&self.bytes)
                .chars()
                .take(300)
                .collect(),
        };
        Err(Error::Graph {
            status: self.status,
            path: short(path),
            message,
        })
    }
}

/// A Graph error with this HTTP status.
pub fn is_status(e: &Error, status: u16) -> bool {
    matches!(e, Error::Graph { status: s, .. } if *s == status)
}

/// Every page of a Graph collection, up to `max` items.
pub fn collect(graph: &Graph, path: &str, max: usize) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let mut next = Some(path.to_string());
    while let Some(p) = next.take() {
        let page = graph.call("GET", &p, None)?;
        out.extend(page["value"].as_array().cloned().unwrap_or_default());
        if out.len() >= max {
            out.truncate(max);
            break;
        }
        next = page["@odata.nextLink"].as_str().map(str::to_string);
    }
    Ok(out)
}

/// The body of an `@odata.bind` to a user, for chat members.
pub fn member(user: &str, base: &str) -> Value {
    json!({
        "@odata.type": "#microsoft.graph.aadUserConversationMember",
        "roles": ["owner"],
        "user@odata.bind": format!("{base}/users('{}')", user.replace('\'', "''")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_url_and_redirect() {
        let login = Login::new("cid", "organizations", SCOPES, 7880);
        let u = url::Url::parse(&login.url).unwrap();
        assert!(u.path().ends_with("/organizations/oauth2/v2.0/authorize"));
        let q: std::collections::HashMap<_, _> = u.query_pairs().collect();
        assert_eq!(q["client_id"], "cid");
        assert_eq!(q["redirect_uri"], "http://localhost:7880");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(
            q["code_challenge"],
            B64URL.encode(Sha256::digest(login.verifier.as_bytes()))
        );
        assert!(q["scope"].contains("offline_access"));
        let state = login.state().to_string();
        assert_eq!(
            login
                .code(&format!("http://localhost:7880/?code=abc&state={state}"))
                .unwrap(),
            "abc"
        );
        assert_eq!(
            login.code(&format!("/?code=xyz&state={state}")).unwrap(),
            "xyz"
        );
        assert!(login.code("/?code=abc&state=other").is_err());
        assert!(login.code(&format!("/?state={state}")).is_err());
        let denied = login
            .code(&format!(
                "/?error=access_denied&error_description=nope&state={state}"
            ))
            .unwrap_err();
        assert!(denied.to_string().contains("nope"));
    }

    #[test]
    fn the_token_only_goes_to_graph() {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "pw",
            crate::crypto::KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        let g = Graph::new(Arc::new(Mutex::new(v)));
        let base = g.base().to_string();
        assert_eq!(g.url("me/chats").unwrap(), format!("{base}/me/chats"));
        assert_eq!(g.url("/me").unwrap(), format!("{base}/me"));
        let next = format!("{base}/me/chats?$skiptoken=x");
        assert_eq!(g.url(&next).unwrap(), next);
        assert!(g.url("https://evil.example/v1.0/me").is_err());
        assert!(g.url(&format!("{base}.evil.example/x")).is_err());
        assert!(g.url("http://graph.microsoft.com/v1.0/me").is_err());
        assert!(matches!(g.call("GET", "me", None), Err(Error::SignedOut)));
    }
}
