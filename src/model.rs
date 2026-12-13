use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The Entra app registration this installation signs in with: the owner's own, in their
/// tenant, so no shared app or third party sits between them and Microsoft.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntraApp {
    /// Application (client) id.
    pub client_id: String,
    /// Directory (tenant) id or domain; `organizations` for a multi-tenant app.
    pub tenant: String,
}

impl EntraApp {
    /// Checks the ids before they go into Microsoft's sign-in URLs, and normalizes them.
    pub fn new(client_id: &str, tenant: &str) -> crate::Result<Self> {
        let guid = |s: &str| {
            uuid::Uuid::parse_str(s.trim())
                .ok()
                .map(|u| u.hyphenated().to_string())
        };
        let Some(client_id) = guid(client_id) else {
            return Err(crate::Error::Invalid(
                "the application (client) id is a GUID like 11111111-2222-3333-4444-555555555555"
                    .into(),
            ));
        };
        if let Some(tenant) = guid(tenant) {
            return Ok(Self { client_id, tenant });
        }
        let tenant = tenant.trim().to_ascii_lowercase();
        let domain = tenant.contains('.')
            && tenant.len() <= 253
            && tenant
                .split('.')
                .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        // `organizations` and `common` only work for apps registered as multi-tenant.
        if !(domain || matches!(tenant.as_str(), "organizations" | "common")) {
            return Err(crate::Error::Invalid(
                "the tenant is the directory (tenant) id, a GUID like the client id, or your \
                 domain like contoso.com"
                    .into(),
            ));
        }
        Ok(Self { client_id, tenant })
    }
}

/// The Microsoft account BreviTeams acts as (delegated, never an app identity).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MsSession {
    /// The Entra application the token was issued to.
    pub client_id: String,
    /// The tenant the sign-in went to (see [`EntraApp::tenant`]).
    pub tenant: String,
    pub refresh_token: String,
    /// The account's Entra object id.
    pub user_id: String,
    pub name: String,
    pub upn: String,
    /// The scopes Microsoft granted.
    pub scopes: String,
}

impl std::fmt::Debug for MsSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsSession")
            .field("upn", &self.upn)
            .field("user_id", &self.user_id)
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Can list and read.
    Read,
    /// Can also create, edit and delete.
    ReadWrite,
}

impl Scope {
    pub fn can_write(self) -> bool {
        matches!(self, Scope::ReadWrite)
    }
}

impl std::str::FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" | "ro" => Ok(Scope::Read),
            "read_write" | "read-write" | "rw" => Ok(Scope::ReadWrite),
            _ => Err(format!("invalid scope '{s}' (use read or read-write)")),
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Scope::Read => "read",
            Scope::ReadWrite => "read-write",
        })
    }
}

/// Access token for agents. Only its SHA-256 hash is stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    pub scope: Scope,
    pub hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub scope: Scope,
    pub created_at: DateTime<Utc>,
}

impl From<&TokenRecord> for TokenInfo {
    fn from(t: &TokenRecord) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            scope: t.scope,
            created_at: t.created_at,
        }
    }
}

/// Plaintext vault contents (only ever kept in memory).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub tokens: Vec<TokenRecord>,
    #[serde(default)]
    pub entra: Option<EntraApp>,
    #[serde(default)]
    pub microsoft: Option<MsSession>,
    /// Default style of the cards built from Markdown (see `card::Style`).
    #[serde(default)]
    pub style: Option<serde_json::Value>,
    #[serde(default)]
    pub cloud: Option<crate::cloudflare::CloudSetup>,
    /// Ids of the Cloudflare API tokens `breviteams setup` created for this vault, so later
    /// runs can offer deleting the unused ones without touching anyone else's tokens.
    #[serde(default)]
    pub setup_tokens: Vec<String>,
    /// The server token in plaintext (encrypted along with the rest of the vault), so the
    /// same connection command can always be shown.
    #[serde(default)]
    pub server_token: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entra_ids_are_checked() {
        let id = "11111111-2222-3333-4444-55555555555A";
        let app = EntraApp::new(id, " Contoso.onmicrosoft.com ").unwrap();
        assert_eq!(app.client_id, id.to_ascii_lowercase());
        assert_eq!(app.tenant, "contoso.onmicrosoft.com");
        assert_eq!(
            EntraApp::new(id, id).unwrap().tenant,
            id.to_ascii_lowercase()
        );
        assert_eq!(
            EntraApp::new(id, "Organizations").unwrap().tenant,
            "organizations"
        );
        // Forms users paste from other tools are normalized.
        let braced = EntraApp::new("{11111111-2222-3333-4444-55555555555a}", "contoso.com");
        assert_eq!(braced.unwrap().client_id, id.to_ascii_lowercase());
        for tenant in [
            "",
            "contoso",
            "a/b.com",
            "evil.com/x",
            "x..com",
            "con toso.com",
        ] {
            assert!(EntraApp::new(id, tenant).is_err(), "{tenant}");
        }
        for client in [
            "",
            "abc",
            "11111111-2222-3333-4444-5555555555",
            "1111111g-2222-3333-4444-555555555555",
        ] {
            assert!(EntraApp::new(client, "organizations").is_err(), "{client}");
        }
    }
}
