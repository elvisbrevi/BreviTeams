use std::path::PathBuf;

/// BreviTeams's data directory. Override it with `BREVITEAMS_HOME`.
pub fn home_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("BREVITEAMS_HOME") {
        return PathBuf::from(p);
    }
    directories::ProjectDirs::from("dev", "brevi", "BreviTeams")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".breviteams"))
}

pub fn vault_path() -> PathBuf {
    if let Some(p) = std::env::var_os("BREVITEAMS_VAULT") {
        return PathBuf::from(p);
    }
    home_dir().join("vault.btv")
}
