use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::crypto::{self, KdfParams, Key, Sealed};
use crate::error::{Error, Result};
use crate::model::*;

const FORMAT: &str = "breviteams-vault";
const VERSION: u32 = 1;
const AAD_DEK: &[u8] = b"breviteams:v1:dek";
const AAD_DATA: &[u8] = b"breviteams:v1:data";
pub const TOKEN_PREFIX: &str = "bt_";

/// On-disk representation: everything sensitive goes inside `data`, encrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub format: String,
    pub version: u32,
    pub kdf: KdfParams,
    pub wrapped_key: Sealed,
    pub data: Sealed,
}

impl VaultFile {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let f: VaultFile = serde_json::from_slice(bytes)
            .map_err(|e| Error::Format(format!("unreadable file: {e}")))?;
        if f.format != FORMAT || f.version != VERSION {
            return Err(Error::Format(format!("{} v{}", f.format, f.version)));
        }
        Ok(f)
    }

    fn unwrap_key(&self, password: &str) -> Result<Key> {
        let kek = self.kdf.derive(password)?;
        let raw = crypto::open(&kek, &self.wrapped_key, AAD_DEK)?;
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::BadPassword)?;
        Ok(zeroize::Zeroizing::new(arr))
    }

    fn decrypt(&self, dek: &Key) -> Result<VaultData> {
        let raw = crypto::open(dek, &self.data, AAD_DATA)?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

/// Checks that some bytes are a vault that opens with `password`.
pub fn verify_bytes(bytes: &[u8], password: &str) -> Result<()> {
    let f = VaultFile::from_bytes(bytes)?;
    let dek = f.unwrap_key(password)?;
    f.decrypt(&dek).map(|_| ())
}

/// An unlocked vault. Every operation re-reads the file under a lock, so
/// several processes (CLI, MCP server) can share it.
pub struct Vault {
    path: PathBuf,
    dek: Key,
    file: VaultFile,
    data: VaultData,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

struct Lock(File);
impl Lock {
    fn exclusive(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path(path))?;
        f.lock()?;
        Ok(Lock(f))
    }
    fn shared(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path(path))?;
        f.lock_shared()?;
        Ok(Lock(f))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Name of the [`Vault::server_token`] token.
pub const SERVER_TOKEN_NAME: &str = "server";

fn new_token(name: &str, scope: Scope) -> Result<(TokenRecord, String)> {
    let name = validate_name(name)?;
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let plain = format!(
        "{TOKEN_PREFIX}{}",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
    );
    let rec = TokenRecord {
        id: new_id(),
        name,
        scope,
        hash: hash_token(&plain),
        created_at: Utc::now(),
    };
    Ok((rec, plain))
}

fn hash_token(token: &str) -> String {
    let d = Sha256::digest(token.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn validate_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Error::Invalid("the name can't be empty".into()));
    }
    if n.chars().count() > 128 {
        return Err(Error::Invalid("the name exceeds 128 characters".into()));
    }
    if n.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(
            "the name contains control characters".into(),
        ));
    }
    Ok(n.to_string())
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Creates a new vault.
    pub fn init(path: &Path, password: &str) -> Result<Self> {
        check_new_password(password)?;
        Self::init_with_kdf(path, password, KdfParams::new_default())
    }

    #[doc(hidden)]
    pub fn init_with_kdf(path: &Path, password: &str, kdf: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::Invalid("the password can't be empty".into()));
        }
        if path.exists() {
            return Err(Error::VaultExists(path.display().to_string()));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let dek = crypto::random_key();
        let kek = kdf.derive(password)?;
        let wrapped_key = crypto::seal(&kek, dek.as_ref(), AAD_DEK)?;
        let data = VaultData::default();
        let file = VaultFile {
            format: FORMAT.into(),
            version: VERSION,
            kdf,
            wrapped_key,
            data: crypto::seal(&dek, &serde_json::to_vec(&data)?, AAD_DATA)?,
        };
        let mut v = Vault {
            path: path.to_path_buf(),
            dek,
            file,
            data,
        };
        let _l = Lock::exclusive(path)?;
        v.write()?;
        Ok(v)
    }

    /// Opens an existing vault with the master password.
    pub fn unlock(path: &Path, password: &str) -> Result<Self> {
        if !path.exists() {
            return Err(Error::VaultNotFound(path.display().to_string()));
        }
        let _l = Lock::shared(path)?;
        let file = VaultFile::from_bytes(&fs::read(path)?)?;
        let dek = file.unwrap_key(password)?;
        let data = file.decrypt(&dek)?;
        Ok(Vault {
            path: path.to_path_buf(),
            dek,
            file,
            data,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn reload(&mut self) -> Result<()> {
        let file = VaultFile::from_bytes(&fs::read(&self.path)?)?;
        self.data = match file.decrypt(&self.dek) {
            Ok(d) => d,
            // Another instance replaced the vault (e.g. by restoring a backup from
            // another install): the data key is no longer the same.
            Err(Error::BadPassword) if file.wrapped_key.ct != self.file.wrapped_key.ct => {
                return Err(Error::VaultReplaced);
            }
            Err(e) => return Err(e),
        };
        self.file = file;
        Ok(())
    }

    fn write(&mut self) -> Result<()> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&self.data)?);
        self.file.data = crypto::seal(&self.dek, &plain, AAD_DATA)?;
        let bytes = serde_json::to_vec_pretty(&self.file)?;
        let tmp = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        write_private(&tmp, &bytes)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Reads the current state from disk.
    pub fn read<R>(&mut self, f: impl FnOnce(&VaultData) -> R) -> Result<R> {
        let _l = Lock::shared(&self.path)?;
        self.reload()?;
        Ok(f(&self.data))
    }

    /// Modifies the vault atomically (lock + reload + write).
    pub fn mutate<R>(&mut self, f: impl FnOnce(&mut VaultData) -> Result<R>) -> Result<R> {
        let _l = Lock::exclusive(&self.path)?;
        self.reload()?;
        let r = f(&mut self.data);
        match r {
            Ok(r) => {
                self.write()?;
                Ok(r)
            }
            Err(e) => {
                self.reload()?;
                Err(e)
            }
        }
    }

    // ----- Tokens ---------------------------------------------------------

    /// Creates a token. Returns its info and the plaintext token (shown only
    /// once).
    pub fn create_token(&mut self, name: &str, scope: Scope) -> Result<(TokenInfo, String)> {
        let (rec, plain) = new_token(name, scope)?;
        let info = TokenInfo::from(&rec);
        self.mutate(|d| {
            if d.tokens.iter().any(|t| t.name == rec.name) {
                return Err(Error::DuplicateToken(rec.name.clone()));
            }
            d.tokens.push(rec);
            Ok(())
        })?;
        Ok((info, plain))
    }

    /// Token agents use to connect to the server (read-write). It's always the same, so the
    /// connection command doesn't change; if it's revoked, a new one is created.
    pub fn server_token(&mut self) -> Result<String> {
        let valid = |d: &VaultData| {
            d.server_token
                .clone()
                .filter(|p| d.tokens.iter().any(|t| t.hash == hash_token(p)))
        };
        if let Some(p) = self.read(valid)? {
            return Ok(p);
        }
        let (mut rec, plain) = new_token(SERVER_TOKEN_NAME, Scope::ReadWrite)?;
        self.mutate(|d| {
            if let Some(p) = valid(d) {
                return Ok(p);
            }
            // If the user already used the name for another token, take the next free one.
            let taken = |n: &str| d.tokens.iter().any(|t| t.name.eq_ignore_ascii_case(n));
            let mut i = 1;
            while taken(&rec.name) {
                i += 1;
                rec.name = format!("{SERVER_TOKEN_NAME}-{i}");
            }
            d.tokens.push(rec);
            d.server_token = Some(plain.clone());
            Ok(plain)
        })
    }

    pub fn list_tokens(&mut self) -> Result<Vec<TokenInfo>> {
        self.read(|d| d.tokens.iter().map(TokenInfo::from).collect())
    }

    pub fn revoke_token(&mut self, key: &str) -> Result<TokenInfo> {
        self.mutate(|d| {
            let i = d
                .tokens
                .iter()
                .position(|t| t.id == key || t.name == key)
                .ok_or_else(|| Error::NotFound(key.to_string()))?;
            Ok(TokenInfo::from(&d.tokens.remove(i)))
        })
    }

    /// Validates a plaintext token and returns its info if it's valid.
    pub fn authenticate(&mut self, token: &str) -> Result<Option<TokenInfo>> {
        let h = hash_token(token.trim());
        self.read(|d| {
            let mut found = None;
            for t in &d.tokens {
                if bool::from(t.hash.as_bytes().ct_eq(h.as_bytes())) {
                    found = Some(TokenInfo::from(t));
                }
            }
            found
        })
    }

    // ----- Account and administration -------------------------------------

    /// The Entra app registration this installation signs in with: the saved one or, for a
    /// session saved without it, the session's.
    pub fn entra_app(&mut self) -> Result<Option<EntraApp>> {
        self.read(|d| {
            d.entra.clone().or_else(|| {
                d.microsoft.as_ref().map(|m| EntraApp {
                    client_id: m.client_id.clone(),
                    tenant: m.tenant.clone(),
                })
            })
        })
    }

    /// Saves a sign-in and the app it went through, in one write.
    pub fn sign_in(&mut self, app: EntraApp, session: MsSession) -> Result<()> {
        self.mutate(|d| {
            d.entra = Some(app);
            d.microsoft = Some(session);
            Ok(())
        })
    }

    /// The signed-in Microsoft account, if any.
    pub fn microsoft(&mut self) -> Result<Option<MsSession>> {
        self.read(|d| d.microsoft.clone())
    }

    pub fn set_microsoft(&mut self, session: Option<MsSession>) -> Result<()> {
        self.mutate(|d| {
            d.microsoft = session;
            Ok(())
        })
    }

    /// Stores the refresh token Microsoft rotated for `used`, and the permissions it now
    /// grants (an admin may have added some), unless the session changed meanwhile (another
    /// sign-in, maybe with another app).
    pub fn rotate_refresh_token(
        &mut self,
        used: &MsSession,
        refresh_token: &str,
        scopes: &str,
    ) -> Result<()> {
        self.mutate(|d| {
            let same = |m: &&mut MsSession| {
                m.user_id == used.user_id
                    && m.client_id == used.client_id
                    && m.refresh_token == used.refresh_token
            };
            if let Some(m) = d.microsoft.as_mut().filter(same) {
                m.refresh_token = refresh_token.to_string();
                if !scopes.trim().is_empty() {
                    m.scopes = scopes.to_string();
                }
            }
            Ok(())
        })
    }

    /// The default style of the cards BreviTeams builds from Markdown.
    pub fn style(&mut self) -> Result<Option<serde_json::Value>> {
        self.read(|d| d.style.clone())
    }

    pub fn set_style(&mut self, style: Option<serde_json::Value>) -> Result<()> {
        self.mutate(|d| {
            d.style = style;
            Ok(())
        })
    }

    pub fn cloud_setup(&mut self) -> Result<Option<crate::cloudflare::CloudSetup>> {
        self.read(|d| d.cloud.clone())
    }

    pub fn set_cloud_setup(&mut self, cloud: Option<crate::cloudflare::CloudSetup>) -> Result<()> {
        self.mutate(|d| {
            d.cloud = cloud;
            Ok(())
        })
    }

    pub fn setup_tokens(&mut self) -> Result<Vec<String>> {
        self.read(|d| d.setup_tokens.clone())
    }

    pub fn set_setup_tokens(&mut self, ids: Vec<String>) -> Result<()> {
        self.mutate(|d| {
            d.setup_tokens = ids;
            Ok(())
        })
    }

    /// The vault's encrypted bytes, exactly as on disk.
    pub fn encrypted_bytes(&self) -> Result<Vec<u8>> {
        let _l = Lock::shared(&self.path)?;
        Ok(fs::read(&self.path)?)
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        check_new_password(new)?;
        let _l = Lock::exclusive(&self.path)?;
        self.reload()?;
        // Check the current password.
        self.file.unwrap_key(old)?;
        let kdf = KdfParams {
            salt: KdfParams::new_default().salt,
            ..self.file.kdf.clone()
        };
        let kek = kdf.derive(new)?;
        self.file.wrapped_key = crypto::seal(&kek, self.dek.as_ref(), AAD_DEK)?;
        self.file.kdf = kdf;
        self.write()
    }
}

/// Minimum length of a new master password.
pub const MIN_PASSWORD_CHARS: usize = 8;

fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::Invalid(format!(
            "the master password must be at least {MIN_PASSWORD_CHARS} characters long"
        )));
    }
    Ok(())
}

/// Writes a file created with 0600 permissions from the start (owner only).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_vault(dir: &tempfile::TempDir) -> Vault {
        Vault::init_with_kdf(
            &dir.path().join("v.btv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap()
    }

    fn session(user: &str) -> MsSession {
        MsSession {
            client_id: "c".into(),
            tenant: "organizations".into(),
            refresh_token: "refresh-secret-value".into(),
            user_id: user.into(),
            name: "Ana".into(),
            upn: "ana@example.com".into(),
            scopes: "Chat.ReadWrite".into(),
        }
    }

    #[test]
    fn microsoft_session_and_style() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.btv");
        let mut v = new_vault(&dir);
        assert!(v.microsoft().unwrap().is_none());
        assert!(v.entra_app().unwrap().is_none());
        v.set_microsoft(Some(session("u1"))).unwrap();
        // A session saved without its app still names it.
        assert_eq!(v.entra_app().unwrap().unwrap().client_id, "c");
        // Another handle (the server) sees it and rotates the refresh token.
        let mut server = Vault::unlock(&path, "pw").unwrap();
        server
            .rotate_refresh_token(&session("u1"), "rotated", "Chat.Read ChatMessage.Send")
            .unwrap();
        let rotated = v.microsoft().unwrap().unwrap();
        assert_eq!(rotated.refresh_token, "rotated");
        assert_eq!(rotated.scopes, "Chat.Read ChatMessage.Send");
        // A rotation for a session that's no longer the signed-in one is dropped: another
        // account, or the same account through another app.
        v.set_microsoft(Some(session("u2"))).unwrap();
        server
            .rotate_refresh_token(&session("u1"), "stale", "")
            .unwrap();
        let current = || {
            Vault::unlock(&path, "pw")
                .unwrap()
                .microsoft()
                .unwrap()
                .unwrap()
        };
        assert_eq!(current().refresh_token, "refresh-secret-value");
        let app_b = EntraApp {
            client_id: "b".into(),
            tenant: "t".into(),
        };
        let mut through_b = session("u2");
        through_b.client_id = "b".into();
        v.sign_in(app_b.clone(), through_b).unwrap();
        server
            .rotate_refresh_token(&session("u2"), "from-app-a", "")
            .unwrap();
        assert_eq!(current().refresh_token, "refresh-secret-value");
        assert_eq!(v.entra_app().unwrap(), Some(app_b));
        v.set_style(Some(serde_json::json!({"accent": "#ff0000"})))
            .unwrap();
        assert_eq!(server.style().unwrap().unwrap()["accent"], "#ff0000");
        let raw = String::from_utf8(fs::read(&path).unwrap()).unwrap();
        assert!(!raw.contains("refresh-secret-value"));
        assert!(matches!(
            Vault::unlock(&path, "wrong"),
            Err(Error::BadPassword)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let v = new_vault(&dir);
        let mode = fs::metadata(v.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn tokens() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = new_vault(&dir);
        let (info, plain) = v.create_token("laptop", Scope::Read).unwrap();
        assert!(plain.starts_with(TOKEN_PREFIX));
        assert_eq!(v.authenticate(&plain).unwrap().unwrap().id, info.id);
        assert!(v.authenticate("bt_fake").unwrap().is_none());
        v.revoke_token("laptop").unwrap();
        assert!(v.authenticate(&plain).unwrap().is_none());

        // The server token is stable and, if revoked, gets renewed.
        let s1 = v.server_token().unwrap();
        assert_eq!(v.server_token().unwrap(), s1);
        assert_eq!(
            v.authenticate(&s1).unwrap().unwrap().scope,
            Scope::ReadWrite
        );
        v.revoke_token(SERVER_TOKEN_NAME).unwrap();
        let s2 = v.server_token().unwrap();
        assert_ne!(s1, s2);
        assert!(v.authenticate(&s2).unwrap().is_some());
        // If another token uses the name, it doesn't fail: it takes another name.
        v.revoke_token(SERVER_TOKEN_NAME).unwrap();
        v.create_token(SERVER_TOKEN_NAME, Scope::Read).unwrap();
        let s3 = v.server_token().unwrap();
        assert_eq!(v.authenticate(&s3).unwrap().unwrap().name, "server-2");
    }

    #[test]
    fn change_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.btv");
        let mut v = new_vault(&dir);
        v.set_microsoft(Some(session("u1"))).unwrap();
        assert!(v.change_password("pw", "short").is_err());
        v.change_password("pw", "new-password").unwrap();
        assert!(Vault::unlock(&path, "pw").is_err());
        let mut v2 = Vault::unlock(&path, "new-password").unwrap();
        assert_eq!(v2.microsoft().unwrap().unwrap().user_id, "u1");
    }
}
