use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The Microsoft account BreviTeams acts as (delegated, never an app identity).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MsSession {
    /// The Entra application the token was issued to.
    pub client_id: String,
    /// The tenant the sign-in went to (`organizations` or a tenant id).
    pub tenant: String,
    pub refresh_token: String,
    /// The account's Entra object id; every Graph call checks `/me` against it.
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
