use crate::authn::{CredentialLoadError, CredentialLoader, CredentialRecord};
use crate::identity::{SecretString, SystemRole};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

/// Loads access-key credentials from a YAML file on disk using pure safe Rust (`yaml-rust2`).
///
/// Supports human user entries (`username`) and opt-in service-account entries (`service_account`)
/// gated by `.with_service_accounts(...)`.
#[derive(Debug, Clone)]
pub struct YamlCredentialLoader {
    path: PathBuf,
    user_roles: HashMap<String, SystemRole>,
    service_accounts: HashSet<String>,
}

impl YamlCredentialLoader {
    pub fn new(path: PathBuf, user_roles: HashMap<String, SystemRole>) -> Self {
        Self {
            path,
            user_roles,
            service_accounts: HashSet::new(),
        }
    }

    /// Configures an allowlist of known service-account names permitted in `credentials.yaml`.
    /// Entries referencing unlisted service accounts are ignored fail-closed.
    pub fn with_service_accounts(mut self, names: impl IntoIterator<Item = String>) -> Self {
        self.service_accounts = names.into_iter().collect();
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl CredentialLoader for YamlCredentialLoader {
    fn load(&self) -> Result<HashMap<String, CredentialRecord>, CredentialLoadError> {
        // Cap credentials file size (16 MiB) to prevent memory exhaustion DoS, and zeroize
        // the raw buffer on drop so plaintext secrets do not linger on the heap.
        const MAX_CREDENTIALS_FILE_BYTES: u64 = 16 * 1024 * 1024;
        use std::io::Read;
        let file = std::fs::File::open(&self.path).map_err(|e| {
            CredentialLoadError::Io(format!("'{}': {}", self.path.display(), e))
        })?;

        #[cfg(all(unix, feature = "audit"))]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    tracing::warn!(
                        path = %self.path.display(),
                        mode = format!("{:04o}", mode),
                        "Credentials file has overly permissive permissions; recommended 0600"
                    );
                }
            }
        }

        let mut raw_bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(MAX_CREDENTIALS_FILE_BYTES + 1)
            .read_to_end(&mut raw_bytes)
            .map_err(|e| CredentialLoadError::Io(format!("'{}': {}", self.path.display(), e)))?;
        if raw_bytes.len() as u64 > MAX_CREDENTIALS_FILE_BYTES {
            return Err(CredentialLoadError::Io(format!(
                "'{}': exceeds maximum allowed size ({} bytes)",
                self.path.display(),
                MAX_CREDENTIALS_FILE_BYTES
            )));
        }
        let content = zeroize::Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *raw_bytes)).map_err(|e| {
                CredentialLoadError::Parse(format!(
                    "'{}': invalid UTF-8: {}",
                    self.path.display(),
                    e
                ))
            })?,
        );

        let docs = YamlLoader::load_from_str(content.as_str()).map_err(|e| {
            CredentialLoadError::Parse(format!("'{}': {}", self.path.display(), e))
        })?;

        let Some(root) = docs.first() else {
            return Ok(HashMap::new());
        };
        if root.is_null() {
            return Ok(HashMap::new());
        }

        let root_map = root.as_hash().ok_or_else(|| {
            CredentialLoadError::Parse(format!(
                "'{}': top-level YAML document must be a mapping",
                self.path.display()
            ))
        })?;

        let Some(creds_yaml) = root_map.get(&Yaml::String("credentials".to_string())) else {
            return Ok(HashMap::new());
        };
        if creds_yaml.is_null() {
            return Ok(HashMap::new());
        }

        let entries = creds_yaml.as_vec().ok_or_else(|| {
            CredentialLoadError::Parse(format!(
                "'{}': 'credentials' must be a sequence",
                self.path.display()
            ))
        })?;

        let mut map: HashMap<String, CredentialRecord> = HashMap::new();
        let user_key = Yaml::String("username".to_string());
        let sa_key = Yaml::String("service_account".to_string());

        for (idx, item) in entries.iter().enumerate() {
            let entry_map = item.as_hash().ok_or_else(|| {
                CredentialLoadError::Parse(format!(
                    "'{}': credentials[{}] must be a mapping",
                    self.path.display(),
                    idx
                ))
            })?;

            // Enforce strict key exclusivity: exactly one of `username` or `service_account`
            // must be present (rejecting both or neither, even if one is null).
            let has_user = entry_map.contains_key(&user_key);
            let has_sa = entry_map.contains_key(&sa_key);
            if has_user == has_sa {
                return Err(CredentialLoadError::Parse(format!(
                    "'{}': credentials[{}] must specify exactly one of 'username' or 'service_account'",
                    self.path.display(),
                    idx
                )));
            }

            let access_key = require_string(entry_map, "access_key", &self.path, idx)?;
            let secret_key = SecretString::new(require_string(
                entry_map,
                "secret_key",
                &self.path,
                idx,
            )?);

            let record = if has_user {
                let username = require_string(entry_map, "username", &self.path, idx)?;
                validate_principal_name(&username, "username", &self.path, idx)?;

                let Some(&role) = self.user_roles.get(&username) else {
                    #[cfg(feature = "audit")]
                    tracing::warn!(
                        username = ?username,
                        "Ignoring credential entry for unknown username"
                    );
                    continue;
                };
                CredentialRecord::user(username, role, secret_key)
            } else {
                let sa_name = require_string(entry_map, "service_account", &self.path, idx)?;
                validate_principal_name(&sa_name, "service_account", &self.path, idx)?;

                if !self.service_accounts.contains(&sa_name) {
                    #[cfg(feature = "audit")]
                    tracing::warn!(
                        service_account = ?sa_name,
                        "Ignoring credential entry for unknown service_account"
                    );
                    continue;
                }
                CredentialRecord::service_account(sa_name, secret_key)
            };

            if access_key.trim().is_empty() {
                return Err(CredentialLoadError::Parse(format!(
                    "'{}': credential for '{}' has an empty access_key",
                    self.path.display(),
                    record.principal.name()
                )));
            }
            if record.secret_key.expose_secret().is_empty() {
                return Err(CredentialLoadError::Parse(format!(
                    "'{}': credential for '{}' has an empty secret_key",
                    self.path.display(),
                    record.principal.name()
                )));
            }

            if map.contains_key(&access_key) {
                return Err(CredentialLoadError::DuplicateAccessKey(access_key));
            }

            map.insert(access_key, record);
        }

        Ok(map)
    }
}

fn validate_principal_name(
    name: &str,
    field: &str,
    path: &Path,
    idx: usize,
) -> Result<(), CredentialLoadError> {
    if name.trim().is_empty() || name.chars().any(|c| c.is_control()) {
        return Err(CredentialLoadError::Parse(format!(
            "'{}': credentials[{}].{} must be non-empty and free of control characters",
            path.display(),
            idx,
            field
        )));
    }
    Ok(())
}

fn require_string(
    map: &yaml_rust2::yaml::Hash,
    field: &str,
    path: &Path,
    idx: usize,
) -> Result<String, CredentialLoadError> {
    let key = Yaml::String(field.to_string());
    match map.get(&key) {
        Some(Yaml::String(s)) => Ok(s.clone()),
        Some(_) => Err(CredentialLoadError::Parse(format!(
            "'{}': credentials[{}].{} must be a string",
            path.display(),
            idx,
            field
        ))),
        None => Err(CredentialLoadError::Parse(format!(
            "'{}': credentials[{}] missing required field '{}'",
            path.display(),
            idx,
            field
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AuthenticatedPrincipal;

    #[test]
    fn loads_valid_credentials_and_rejects_empty_or_duplicate_entries() {
        let dir = std::env::temp_dir().join(format!(
            "tenant-authz-yaml-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let roles = HashMap::from([("alice".to_string(), SystemRole::Admin)]);

        let valid_path = dir.join("valid.yaml");
        std::fs::write(
            &valid_path,
            "credentials:\n  - username: alice\n    access_key: AKIA123\n    secret_key: supersecret\n  - service_account: ci-bot\n    access_key: SA_KEY_1\n    secret_key: botsecret\n",
        )
        .unwrap();
        let loaded = YamlCredentialLoader::new(valid_path, roles.clone())
            .with_service_accounts(["ci-bot".to_string()])
            .load()
            .unwrap();
        let rec = loaded.get("AKIA123").unwrap();
        assert_eq!(rec.principal, AuthenticatedPrincipal::user("alice", SystemRole::Admin));
        assert_eq!(rec.secret_key.expose_secret(), "supersecret");

        let sa_rec = loaded.get("SA_KEY_1").unwrap();
        assert_eq!(sa_rec.principal, AuthenticatedPrincipal::service_account("ci-bot"));
        assert_eq!(sa_rec.secret_key.expose_secret(), "botsecret");

        // Ambiguous entry with both username and service_account must fail closed
        let ambig_path = dir.join("ambig.yaml");
        std::fs::write(
            &ambig_path,
            "credentials:\n  - username: alice\n    service_account: ci-bot\n    access_key: AKIA1\n    secret_key: s1\n",
        )
        .unwrap();
        assert!(matches!(
            YamlCredentialLoader::new(ambig_path, roles.clone()).load(),
            Err(CredentialLoadError::Parse(_))
        ));

        let dup_path = dir.join("dup.yaml");
        std::fs::write(
            &dup_path,
            "credentials:\n  - username: alice\n    access_key: AKIA1\n    secret_key: s1\n  - username: alice\n    access_key: AKIA1\n    secret_key: s2\n",
        )
        .unwrap();
        assert!(matches!(
            YamlCredentialLoader::new(dup_path, roles.clone()).load(),
            Err(CredentialLoadError::DuplicateAccessKey(_))
        ));

        let empty_secret_path = dir.join("empty_secret.yaml");
        std::fs::write(
            &empty_secret_path,
            "credentials:\n  - username: alice\n    access_key: AKIA123\n    secret_key: \"\"\n",
        )
        .unwrap();
        assert!(matches!(
            YamlCredentialLoader::new(empty_secret_path, roles.clone()).load(),
            Err(CredentialLoadError::Parse(_))
        ));

        let empty_key_path = dir.join("empty_key.yaml");
        std::fs::write(
            &empty_key_path,
            "credentials:\n  - username: alice\n    access_key: \"  \"\n    secret_key: supersecret\n",
        )
        .unwrap();
        assert!(matches!(
            YamlCredentialLoader::new(empty_key_path, roles).load(),
            Err(CredentialLoadError::Parse(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
