//! Automatic Cloudflare setup: tunnel, DNS record and, optionally, Cloudflare Access with
//! a Service Token.
//!
//! It authenticates with an API token that the wizard creates after the user
//! signs in to Cloudflare in the browser (see [`OAuthLogin`]), so the user
//! doesn't need one beforehand.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

pub const DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";
pub const DEFAULT_PORT: u16 = 7879;
/// Anthropic's published outbound ranges (platform.claude.com/docs/en/api/ip-addresses):
/// claude.ai custom connectors reach the server from them.
pub const ANTHROPIC_OUTBOUND_IPS: &[&str] = &["160.79.104.0/21", "153.61.208.0/20"];

/// Permissions the token requests. The dashboard ignores unknown keys, which
/// is why they are checked one by one afterwards in [`CfApi::preflight`].
const TOKEN_PERMISSIONS: &[(&str, &str)] = &[
    ("account_settings", "read"),
    ("argotunnel", "edit"),
    ("teams", "edit"),
    ("access", "edit"),
    ("zone", "read"),
    ("dns", "edit"),
];

/// Public BreviTeams client (PKCE, no secret) registered in Cloudflare.
pub const OAUTH_CLIENT_ID: &str = "e1cb09b5864da81de67c8926b7a9ed89";
/// Where Cloudflare sends the browser after the login; the wizard listens on it.
pub const OAUTH_REDIRECT: &str = "http://127.0.0.1:7878/callback";
const OAUTH_AUTHORIZE: &str = "https://dash.cloudflare.com/oauth2/auth";
const OAUTH_TOKEN: &str = "https://dash.cloudflare.com/oauth2/token";
/// The login only creates the API token and, if asked, a new domain.
const OAUTH_SCOPES: &str = "user-api-tokens.write zone.write";

/// Permission groups of the token the wizard creates, as (resource scope, API name).
const TOKEN_PERMISSION_GROUPS: &[(&str, &str)] = &[
    ("com.cloudflare.api.account", "Account Settings Read"),
    ("com.cloudflare.api.account", "Cloudflare Tunnel Write"),
    (
        "com.cloudflare.api.account",
        "Access: Apps and Policies Write",
    ),
    ("com.cloudflare.api.account", "Access: Service Tokens Write"),
    ("com.cloudflare.api.account.zone", "Zone Read"),
    ("com.cloudflare.api.account.zone", "DNS Write"),
];

/// A browser login to Cloudflare (OAuth with PKCE). The resulting token is
/// short-lived and only used to create the API token.
pub struct OAuthLogin {
    /// Link the user opens to sign in.
    pub url: String,
    state: String,
    verifier: zeroize::Zeroizing<String>,
}

impl OAuthLogin {
    pub fn new() -> Self {
        let random = || {
            use rand::RngCore;
            let mut b = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut b);
            B64URL.encode(b)
        };
        let (state, verifier) = (random(), zeroize::Zeroizing::new(random()));
        let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
        let mut u = url::Url::parse(OAUTH_AUTHORIZE).expect("fixed url");
        u.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", OAUTH_CLIENT_ID)
            .append_pair("redirect_uri", OAUTH_REDIRECT)
            .append_pair("scope", OAUTH_SCOPES)
            .append_pair("state", &state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Self {
            url: u.to_string(),
            state,
            verifier,
        }
    }

    /// Random value that ties the redirect to this login.
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Code sent back by Cloudflare in the redirect (full URL or just its path).
    fn code(&self, redirect: &str) -> Result<String> {
        let u = url::Url::parse(OAUTH_REDIRECT)
            .and_then(|base| base.join(redirect.trim()))
            .map_err(api_err)?;
        let q: std::collections::HashMap<_, _> = u.query_pairs().collect();
        if let Some(e) = q.get("error") {
            let why = q.get("error_description").unwrap_or(e);
            return Err(Error::Cloud(format!("the login wasn't authorized: {why}")));
        }
        if q.get("state").map(|s| s.as_ref()) != Some(self.state.as_str()) {
            return Err(Error::Cloud(
                "that address isn't from this login; run the wizard again".into(),
            ));
        }
        q.get("code")
            .map(|c| c.to_string())
            .ok_or_else(|| Error::Cloud("the address has no login code".into()))
    }

    /// Exchanges the redirect for a Cloudflare access token.
    pub fn finish(&self, redirect: &str) -> Result<zeroize::Zeroizing<String>> {
        let code = self.code(redirect)?;
        let mut resp = crate::http_agent(Duration::from_secs(30), false)
            .post(OAUTH_TOKEN)
            .send_form([
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", OAUTH_REDIRECT),
                ("client_id", OAUTH_CLIENT_ID),
                ("code_verifier", &self.verifier),
            ])
            .map_err(api_err)?;
        let text = resp.body_mut().read_to_string().map_err(api_err)?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        match v["access_token"].as_str() {
            Some(t) => Ok(zeroize::Zeroizing::new(t.to_string())),
            None => Err(Error::Cloud(format!(
                "the login didn't return a token: {}",
                v["error_description"]
                    .as_str()
                    .unwrap_or(&text.chars().take(200).collect::<String>())
            ))),
        }
    }
}

impl Default for OAuthLogin {
    fn default() -> Self {
        Self::new()
    }
}

/// State of the Cloudflare setup, stored encrypted in the vault.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudSetup {
    pub account_id: String,
    pub zone_id: String,
    pub hostname: String,
    pub tunnel_id: String,
    pub tunnel_token: String,
    pub access_app_id: Option<String>,
    pub service_token_id: Option<String>,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    /// Local port the tunnel points to (the one `breviteams serve` uses).
    #[serde(default = "default_port")]
    pub local_port: u16,
}

fn default_port() -> u16 {
    7879
}

impl std::fmt::Debug for CloudSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudSetup")
            .field("account_id", &self.account_id)
            .field("hostname", &self.hostname)
            .field("tunnel_id", &self.tunnel_id)
            .field("access", &self.access_app_id.is_some())
            .finish_non_exhaustive()
    }
}

impl CloudSetup {
    pub fn public_url(&self) -> String {
        format!("https://{}", self.hostname)
    }

    /// Access Service Token credentials (id, secret), if configured.
    pub fn cf_access(&self) -> Option<(String, String)> {
        self.cf_access_client_id
            .clone()
            .zip(self.cf_access_client_secret.clone())
    }
}

/// URL that opens the Cloudflare dashboard with a pre-filled token.
pub fn token_template_url() -> String {
    let perms: Vec<Value> = TOKEN_PERMISSIONS
        .iter()
        .map(|(k, t)| json!({"key": k, "type": t}))
        .collect();
    let mut u =
        url::Url::parse("https://dash.cloudflare.com/profile/api-tokens").expect("fixed url");
    u.query_pairs_mut()
        .append_pair("permissionGroupKeys", &Value::Array(perms).to_string())
        .append_pair("accountId", "*")
        .append_pair("zoneId", "all")
        .append_pair("name", "BreviTeams");
    u.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Named {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub account_id: String,
}

/// Wizard options.
#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub account_id: String,
    pub zone: Zone,
    /// Full name, e.g. `teams.mydomain.com`.
    pub hostname: String,
    /// Local port of `breviteams serve`.
    pub local_port: u16,
    /// Protect with Cloudflare Access (Service Token).
    pub access: bool,
}

pub struct CfApi {
    base: String,
    token: String,
    agent: ureq::Agent,
}

/// Turns a 403 into a message saying which permission is missing. The preflight
/// check can only read, so a missing write permission shows up here.
fn need(perm: &'static str) -> impl FnOnce(Error) -> Error {
    move |e| match e {
        Error::CloudApi { status: 403, .. } => Error::Cloud(format!(
            "the token is missing the \"{perm}\" permission (Cloudflare returned 403). Edit it at \
             dash.cloudflare.com/profile/api-tokens and run the wizard again: whatever was already created is reused."
        )),
        e => e,
    }
}

fn api_err(e: impl std::fmt::Display) -> Error {
    Error::Cloud(e.to_string())
}

impl CfApi {
    pub fn new(token: &str) -> Self {
        let base = std::env::var("BREVITEAMS_CF_API").unwrap_or_else(|_| DEFAULT_API.to_string());
        Self::with_base(token, &base)
    }

    pub fn with_base(token: &str, base: &str) -> Self {
        let agent = crate::http_agent(Duration::from_secs(60), false);
        Self {
            base: base.trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            agent,
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {}", self.token);
        let resp = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("Authorization", &auth).call(),
            ("DELETE", _) => self
                .agent
                .delete(&url)
                .header("Authorization", &auth)
                .call(),
            (m, b) => {
                let b = b.unwrap_or_else(|| json!({}));
                let req = match m {
                    "POST" => self.agent.post(&url),
                    "PUT" => self.agent.put(&url),
                    "PATCH" => self.agent.patch(&url),
                    _ => return Err(api_err(format!("method {m}"))),
                };
                req.header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .send(b.to_string().as_bytes())
            }
        }
        .map_err(api_err)?;
        let status = resp.status().as_u16();
        let mut resp = resp;
        let text = resp.body_mut().read_to_string().map_err(api_err)?;
        let v: Value = serde_json::from_str(&text).map_err(|_| {
            api_err(format!(
                "{method} {path}: HTTP {status}: {}",
                text.chars().take(200).collect::<String>()
            ))
        })?;
        if v.get("success").and_then(Value::as_bool) == Some(false) || status >= 400 {
            let errs = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|e| {
                            let msg = e["message"]
                                .as_str()
                                .or_else(|| e["error"].as_str())
                                .unwrap_or("?");
                            format!("{msg} ({})", e["code"])
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            return Err(Error::CloudApi {
                status,
                path: path.to_string(),
                message: errs,
            });
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    fn list<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<Vec<T>> {
        let v = self.call("GET", path, None)?;
        serde_json::from_value(v).map_err(api_err)
    }

    /// Verifies the token and returns its id.
    pub fn verify(&self) -> Result<String> {
        let v = self.call("GET", "/user/tokens/verify", None)?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| api_err("token has no id"))
    }

    pub fn accounts(&self) -> Result<Vec<Named>> {
        self.list("/accounts?per_page=50")
    }

    /// Active domains on the account.
    pub fn zones(&self) -> Result<Vec<Zone>> {
        let v = self.call("GET", "/zones?per_page=50&status=active", None)?;
        let arr = v.as_array().cloned().unwrap_or_default();
        Ok(arr.iter().filter_map(zone).collect())
    }

    /// Adds a domain to the account. Returns it with the nameservers to set at the registrar.
    /// If it's already there (e.g. added on an earlier run, still pending), returns that one.
    pub fn create_zone(&self, account_id: &str, name: &str) -> Result<(Zone, Vec<String>)> {
        let existing: Vec<Value> = self.list(&format!("/zones?name={}", urlencode(name)))?;
        let v = match existing.into_iter().next() {
            Some(v) => v,
            None => self.call(
                "POST",
                "/zones",
                Some(json!({"name": name, "account": {"id": account_id}, "type": "full"})),
            )?,
        };
        let ns = v["name_servers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| n.as_str().map(str::to_string))
            .collect();
        Ok((zone(&v).ok_or_else(|| api_err("zone without id"))?, ns))
    }

    /// Deletes an API token; one that no longer exists counts as deleted.
    pub fn delete_token(&self, id: &str) -> Result<()> {
        match self.call("DELETE", &format!("/user/tokens/{id}"), None) {
            Ok(_) | Err(Error::CloudApi { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Creates a user API token with [`TOKEN_PERMISSION_GROUPS`] on every
    /// account and domain. Returns its id and value.
    pub fn create_token(&self, name: &str) -> Result<(String, zeroize::Zeroizing<String>)> {
        let mut by_scope: Vec<(&str, Vec<Value>)> = Vec::new();
        for &(scope, group) in TOKEN_PERMISSION_GROUPS {
            let found: Vec<Value> = self.list(&format!(
                "/user/tokens/permission_groups?name={}&scope={}",
                urlencode(group),
                urlencode(scope)
            ))?;
            let id = found
                .iter()
                .find(|g| {
                    g["name"] == group
                        && g["scopes"]
                            .as_array()
                            .is_some_and(|s| s.iter().any(|x| x == scope))
                })
                .map(|g| g["id"].clone())
                .ok_or_else(|| {
                    Error::Cloud(format!("the \"{group}\" permission isn't available"))
                })?;
            match by_scope.iter_mut().find(|(s, _)| *s == scope) {
                Some((_, ids)) => ids.push(json!({"id": id})),
                None => by_scope.push((scope, vec![json!({"id": id})])),
            }
        }
        let policies: Vec<Value> = by_scope
            .into_iter()
            .map(|(scope, groups)| {
                json!({"effect": "allow", "resources": {format!("{scope}.*"): "*"}, "permission_groups": groups})
            })
            .collect();
        let v = self.call(
            "POST",
            "/user/tokens",
            Some(json!({"name": name, "policies": policies})),
        )?;
        match (v["id"].as_str(), v["value"].as_str()) {
            (Some(id), Some(value)) => {
                Ok((id.to_string(), zeroize::Zeroizing::new(value.to_string())))
            }
            _ => Err(api_err("Cloudflare didn't return the token's id and value")),
        }
    }

    /// Checks that the token has every required permission. Returns the list
    /// of missing permissions (worded as in the Cloudflare dashboard).
    pub fn preflight(&self, account_id: &str, zone_id: &str) -> Vec<&'static str> {
        let checks: [(&str, String); 4] = [
            (
                "Account · Cloudflare Tunnel · Edit",
                format!("/accounts/{account_id}/cfd_tunnel?per_page=1"),
            ),
            (
                "Account · Access: Service Tokens · Edit",
                format!("/accounts/{account_id}/access/service_tokens"),
            ),
            (
                "Account · Access: Apps and Policies · Edit",
                format!("/accounts/{account_id}/access/apps"),
            ),
            (
                "Zone · DNS · Edit",
                format!("/zones/{zone_id}/dns_records?per_page=1"),
            ),
        ];
        checks
            .into_iter()
            .filter(|(_, p)| {
                matches!(
                    self.call("GET", p, None),
                    Err(Error::CloudApi {
                        status: 401 | 403,
                        ..
                    })
                )
            })
            .map(|(n, _)| n)
            .collect()
    }

    /// Creates (or reuses) a Cloudflare-managed tunnel. Returns (id, token).
    pub fn ensure_tunnel(&self, account_id: &str, name: &str) -> Result<(String, String)> {
        let existing: Vec<Value> = self.list(&format!(
            "/accounts/{account_id}/cfd_tunnel?is_deleted=false&name={}",
            urlencode(name)
        ))?;
        let id = match existing
            .iter()
            .find(|t| t["name"] == name)
            .and_then(|t| t["id"].as_str())
        {
            Some(id) => id.to_string(),
            None => {
                let v = self.call(
                    "POST",
                    &format!("/accounts/{account_id}/cfd_tunnel"),
                    Some(json!({"name": name, "config_src": "cloudflare"})),
                )?;
                let id = v["id"]
                    .as_str()
                    .ok_or_else(|| api_err("tunnel has no id"))?
                    .to_string();
                if let Some(t) = v["token"].as_str() {
                    return Ok((id, t.to_string()));
                }
                id
            }
        };
        let tok = self.call(
            "GET",
            &format!("/accounts/{account_id}/cfd_tunnel/{id}/token"),
            None,
        )?;
        let tok = tok
            .as_str()
            .ok_or_else(|| api_err("empty tunnel token"))?
            .to_string();
        Ok((id, tok))
    }

    pub fn configure_tunnel(
        &self,
        account_id: &str,
        tunnel_id: &str,
        hostname: &str,
        service: &str,
    ) -> Result<()> {
        self.call(
            "PUT",
            &format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations"),
            Some(json!({"config": {"ingress": [
                {"hostname": hostname, "service": service, "originRequest": {}},
                {"service": "http_status:404"}
            ]}})),
        )?;
        Ok(())
    }

    pub fn upsert_cname(&self, zone_id: &str, hostname: &str, target: &str) -> Result<()> {
        let existing: Vec<Value> = self.list(&format!(
            "/zones/{zone_id}/dns_records?name={}",
            urlencode(hostname)
        ))?;
        let body = json!({"type": "CNAME", "name": hostname, "content": target, "proxied": true,
                          "comment": "BreviTeams"});
        match existing.first().and_then(|r| r["id"].as_str()) {
            Some(id) => {
                self.call(
                    "PUT",
                    &format!("/zones/{zone_id}/dns_records/{id}"),
                    Some(body),
                )?;
            }
            None => {
                self.call("POST", &format!("/zones/{zone_id}/dns_records"), Some(body))?;
            }
        }
        Ok(())
    }

    /// Creates a Service Token or, if one with that name already exists, rotates
    /// its secret (the client_id stays the same). That way, running the wizard
    /// again leaves no orphaned tokens. Returns (id, client_id, client_secret).
    pub fn create_service_token(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<(String, String, String)> {
        let base = format!("/accounts/{account_id}/access/service_tokens");
        let existing: Vec<Value> = self.list(&base)?;
        let s = |v: &Value, k: &str| {
            v[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| api_err(format!("missing {k}")))
        };
        if let Some(t) = existing.iter().find(|t| t["name"] == name) {
            let id = s(t, "id")?;
            let v = self.call("POST", &format!("{base}/{id}/rotate"), Some(json!({})))?;
            let client_id = v["client_id"]
                .as_str()
                .map(str::to_string)
                .map_or_else(|| s(t, "client_id"), Ok)?;
            return Ok((id, client_id, s(&v, "client_secret")?));
        }
        let v = self.call(
            "POST",
            &base,
            Some(json!({"name": name, "duration": "forever"})),
        )?;
        Ok((s(&v, "id")?, s(&v, "client_id")?, s(&v, "client_secret")?))
    }

    /// Deletes what [`Self::ensure_access_app`] and the Service Token created for `hostname`,
    /// matched by BreviTeams's names so Access you set up yourself is left alone. A token without
    /// Access permissions means there's nothing of ours to remove. Returns how many were deleted.
    pub fn remove_access(&self, account_id: &str, hostname: &str) -> Result<usize> {
        let base = format!("/accounts/{account_id}/access");
        let apps = [
            format!("BreviTeams ({hostname})"),
            format!("BreviTeams ({hostname}) sign-in"),
        ];
        let ours = format!("BreviTeams {hostname}");
        let named = |x: &Value| {
            x["name"].as_str().is_some_and(|n| {
                apps.iter().any(|a| a == n) || n == ours || n.starts_with(&format!("{ours} "))
            })
        };
        // Applications first: Cloudflare won't delete a policy or token that one still uses.
        let mut n = 0;
        for kind in ["apps", "policies", "service_tokens"] {
            let list: Vec<Value> = match self.list(&format!("{base}/{kind}")) {
                Err(Error::CloudApi { status: 403, .. }) if n == 0 => return Ok(0),
                r => r?,
            };
            for id in list
                .iter()
                .filter(|x| named(x))
                .filter_map(|x| x["id"].as_str())
            {
                match self.call("DELETE", &format!("{base}/{kind}/{id}"), None) {
                    Ok(_) => n += 1,
                    Err(Error::CloudApi { status: 404, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(n)
    }

    /// Creates or updates a reusable Access policy by name. Returns its id.
    fn upsert_policy(&self, account_id: &str, body: Value) -> Result<String> {
        let base = format!("/accounts/{account_id}/access/policies");
        let policies: Vec<Value> = self.list(&base)?;
        let existing = policies
            .iter()
            .find(|p| p["name"] == body["name"])
            .and_then(|p| p["id"].as_str());
        let v = match existing {
            Some(id) => self.call("PUT", &format!("{base}/{id}"), Some(body))?,
            None => self.call("POST", &base, Some(body))?,
        };
        v["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| api_err("policy has no id"))
    }

    /// Creates or updates the self-hosted Access application for `domain`. Returns its id.
    fn upsert_app(
        &self,
        account_id: &str,
        domain: &str,
        name: &str,
        policies: &[String],
    ) -> Result<String> {
        let base = format!("/accounts/{account_id}/access/apps");
        let body = json!({
            "name": name,
            "domain": domain,
            "type": "self_hosted",
            "session_duration": "24h",
            "policies": policies.iter().enumerate()
                .map(|(i, id)| json!({"id": id, "precedence": i + 1}))
                .collect::<Vec<_>>(),
        });
        let apps: Vec<Value> = self.list(&base)?;
        let existing = apps
            .iter()
            // By name too: an Access app the user made for the same domain isn't ours.
            .find(|a| a["domain"] == domain && a["name"] == name)
            .and_then(|a| a["id"].as_str());
        let v = match existing {
            Some(id) => self.call("PUT", &format!("{base}/{id}"), Some(body))?,
            None => self.call("POST", &base, Some(body))?,
        };
        v["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| api_err("application has no id"))
    }

    /// Creates or updates the Access application for `hostname`: it lets in the given
    /// Service Token and Anthropic's servers (claude.ai custom connectors, which then
    /// sign in with OAuth), and leaves the OAuth sign-in page open for the browser.
    /// Returns the main application's id.
    pub fn ensure_access_app(
        &self,
        account_id: &str,
        hostname: &str,
        service_token_id: &str,
    ) -> Result<String> {
        let service = self.upsert_policy(
            account_id,
            json!({
                "name": format!("BreviTeams {hostname}"),
                "decision": "non_identity",
                "include": [{"service_token": {"token_id": service_token_id}}]
            }),
        )?;
        let claude = self.upsert_policy(
            account_id,
            json!({
                "name": format!("BreviTeams {hostname} Claude"),
                "decision": "bypass",
                "include": ANTHROPIC_OUTBOUND_IPS.iter()
                    .map(|ip| json!({"ip": {"ip": ip}}))
                    .collect::<Vec<_>>(),
            }),
        )?;
        let sign_in = self.upsert_policy(
            account_id,
            json!({
                "name": format!("BreviTeams {hostname} sign-in"),
                "decision": "bypass",
                "include": [{"everyone": {}}]
            }),
        )?;
        let app = self.upsert_app(
            account_id,
            hostname,
            &format!("BreviTeams ({hostname})"),
            &[service, claude],
        )?;
        // The consent page asks for the master password itself.
        self.upsert_app(
            account_id,
            &format!("{hostname}/authorize"),
            &format!("BreviTeams ({hostname}) sign-in"),
            &[sign_in],
        )?;
        Ok(app)
    }

    /// Runs the whole setup. `progress` receives one message per step.
    pub fn run_setup(
        &self,
        opts: &SetupOptions,
        mut progress: impl FnMut(&str),
    ) -> Result<CloudSetup> {
        let a = &opts.account_id;
        progress("Verifying the token…");
        self.verify()?;

        let missing = self.preflight(a, &opts.zone.id);
        let needs_access = |p: &&str| p.contains("Access");
        let missing: Vec<_> = missing
            .into_iter()
            .filter(|p| opts.access || !needs_access(p))
            .collect();
        if !missing.is_empty() {
            return Err(Error::Cloud(format!(
                "the token is missing permissions: {}. Edit it at dash.cloudflare.com/profile/api-tokens and try again.",
                missing.join(", ")
            )));
        }

        let tunnel_name = format!("breviteams-{}", opts.hostname.replace('.', "-"));
        progress(&format!("Creating tunnel \"{tunnel_name}\"…"));
        const TUNNEL: &str = "Account · Cloudflare Tunnel · Edit";
        let (tunnel_id, tunnel_token) =
            self.ensure_tunnel(a, &tunnel_name).map_err(need(TUNNEL))?;
        self.configure_tunnel(
            a,
            &tunnel_id,
            &opts.hostname,
            &format!("http://localhost:{}", opts.local_port),
        )
        .map_err(need(TUNNEL))?;

        progress(&format!("Pointing {} to the tunnel…", opts.hostname));
        self.upsert_cname(
            &opts.zone.id,
            &opts.hostname,
            &format!("{tunnel_id}.cfargotunnel.com"),
        )
        .map_err(need("Zone · DNS · Edit"))?;

        let mut cloud = CloudSetup {
            account_id: a.clone(),
            zone_id: opts.zone.id.clone(),
            hostname: opts.hostname.clone(),
            tunnel_id,
            tunnel_token,
            access_app_id: None,
            service_token_id: None,
            cf_access_client_id: None,
            cf_access_client_secret: None,
            local_port: opts.local_port,
        };
        if !opts.access {
            // The server's own tokens (and OAuth) protect it; Access from an earlier setup goes.
            // If that fails, stop: saving the setup without its Service Token would lock agents out.
            let n = self.remove_access(a, &opts.hostname).map_err(|e| {
                Error::Cloud(format!(
                    "couldn't remove the Cloudflare Access protection of an earlier setup ({e}); \
                     run the wizard again, or use `--access` to keep it"
                ))
            })?;
            if n > 0 {
                progress("Removed the Cloudflare Access protection of an earlier setup");
            }
        }
        if opts.access {
            progress("Protecting with Cloudflare Access (Service Token)…");
            let (st_id, cid, secret) = self
                .create_service_token(a, &format!("BreviTeams {}", opts.hostname))
                .map_err(need("Account · Access: Service Tokens · Edit"))?;
            let app_id = self
                .ensure_access_app(a, &opts.hostname, &st_id)
                .map_err(need("Account · Access: Apps and Policies · Edit"))?;
            cloud.access_app_id = Some(app_id);
            cloud.service_token_id = Some(st_id);
            cloud.cf_access_client_id = Some(cid);
            cloud.cf_access_client_secret = Some(secret);
        }
        progress("Done.");
        Ok(cloud)
    }
}

fn zone(z: &Value) -> Option<Zone> {
    Some(Zone {
        id: z.get("id")?.as_str()?.to_string(),
        name: z.get("name")?.as_str()?.to_string(),
        account_id: z.pointer("/account/id")?.as_str()?.to_string(),
    })
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_url_contains_permissions() {
        let u = token_template_url();
        assert!(u.starts_with("https://dash.cloudflare.com/profile/api-tokens?"));
        let parsed = url::Url::parse(&u).unwrap();
        let perms = parsed
            .query_pairs()
            .find(|(k, _)| k == "permissionGroupKeys")
            .unwrap()
            .1;
        let v: Value = serde_json::from_str(&perms).unwrap();
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .any(|p| p["key"] == "argotunnel")
        );
    }

    #[test]
    fn oauth_login() {
        let login = OAuthLogin::new();
        let u = url::Url::parse(&login.url).unwrap();
        let q: std::collections::HashMap<_, _> = u.query_pairs().collect();
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["scope"], OAUTH_SCOPES);
        assert_eq!(q["redirect_uri"], OAUTH_REDIRECT);
        let challenge = B64URL.encode(Sha256::digest(login.verifier.as_bytes()));
        assert_eq!(q["code_challenge"], challenge);
        let state = &q["state"];

        // Pasted address or the path the local listener receives.
        let full = format!("{OAUTH_REDIRECT}?code=abc&state={state}");
        assert_eq!(login.code(&full).unwrap(), "abc");
        assert_eq!(
            login
                .code(&format!("/callback?code=abc&state={state}"))
                .unwrap(),
            "abc"
        );
        assert!(
            login
                .code(&format!("{OAUTH_REDIRECT}?code=abc&state=other"))
                .is_err()
        );
        assert!(login.code(&format!("{OAUTH_REDIRECT}?code=abc")).is_err());
        let denied = login
            .code(&format!(
                "{OAUTH_REDIRECT}?error=access_denied&state={state}"
            ))
            .unwrap_err();
        assert!(denied.to_string().contains("access_denied"));
    }
}
