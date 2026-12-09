use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use caseless::Caseless;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::local_boundary::open_read_only;

pub const CATALOG_SCHEMA: &str = "signet.identity-catalog.v1";
const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
const MAX_IDENTITIES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogError {
    LocationUnavailable,
    Unavailable,
    Io,
}

impl CatalogError {
    pub fn code(self) -> &'static str {
        match self {
            Self::LocationUnavailable => "catalog-location-unavailable",
            Self::Unavailable => "catalog-unavailable",
            Self::Io => "catalog-io-failure",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEntry {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogFile {
    schema_version: String,
    identities: Vec<IdentityEntry>,
}

pub fn catalog_dir() -> Result<PathBuf, CatalogError> {
    #[cfg(debug_assertions)]
    if let Some(path) = env::var_os("SIGNET_TEST_CATALOG_DIR") {
        return Ok(PathBuf::from(path));
    }
    let root = env::var_os("LOCALAPPDATA").ok_or(CatalogError::LocationUnavailable)?;
    Ok(PathBuf::from(root).join("Signet"))
}

fn catalog_file(directory: &Path) -> PathBuf {
    directory.join("identity-catalog.json")
}

pub fn list(directory: &Path) -> Result<Vec<IdentityEntry>, CatalogError> {
    let file = match open_read_only(&catalog_file(directory)) {
        Ok(file) => file,
        Err(error) if error.reason == "path-not-found" => return Ok(Vec::new()),
        Err(_) => return Err(CatalogError::Unavailable),
    };
    read_catalog(file)
}

fn read_catalog(file: File) -> Result<Vec<IdentityEntry>, CatalogError> {
    let mut bytes = Vec::new();
    file.take(MAX_CATALOG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CatalogError::Io)?;
    if bytes.len() as u64 > MAX_CATALOG_BYTES {
        return Err(CatalogError::Unavailable);
    }
    let catalog: CatalogFile =
        serde_json::from_slice(&bytes).map_err(|_| CatalogError::Unavailable)?;
    if catalog.schema_version != CATALOG_SCHEMA || !valid_entries(&catalog.identities) {
        return Err(CatalogError::Unavailable);
    }
    Ok(catalog.identities)
}

fn valid_entries(entries: &[IdentityEntry]) -> bool {
    entries.len() <= MAX_IDENTITIES
        && entries.iter().enumerate().all(|(index, entry)| {
            valid_id(&entry.id)
                && valid_name(&entry.name)
                && !entries[..index]
                    .iter()
                    .any(|other| other.id == entry.id || same_name(&other.name, &entry.name))
        })
}

fn valid_id(id: &str) -> bool {
    id.len() == 35
        && id.starts_with("id:")
        && id[3..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_name(name: &str) -> bool {
    let length = name.chars().count();
    (1..=80).contains(&length)
        && !name.chars().any(|character| {
            character.is_control()
                || matches!(
                    character,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

fn same_name(left: &str, right: &str) -> bool {
    folded_key(left) == folded_key(right)
}

fn folded_key(name: &str) -> String {
    name.chars().nfd().default_case_fold().nfd().collect()
}

#[cfg(test)]
mod tests {
    use super::{IdentityEntry, same_name, valid_entries, valid_name};

    #[test]
    fn unicode_duplicate_rules_are_canonical_and_case_folded() {
        assert!(same_name("Café", "cafe\u{301}"));
        assert!(same_name("MASSE", "Maße"));
        assert!(same_name("όσος", "ΌΣΟΣ"));
        assert!(!same_name("Personal", "Business"));
    }

    #[test]
    fn name_validation_enforces_length_and_character_rules() {
        for accepted in ["Personal", "Café", "团队", "a"] {
            assert!(valid_name(accepted));
        }
        for rejected in ["", "bad\nname", "bad\u{202e}name", "bad\u{200e}name"] {
            assert!(!valid_name(rejected));
        }
        assert!(!valid_name(&"x".repeat(81)));
    }

    #[test]
    fn catalog_validation_rejects_too_many_entries() {
        let entries: Vec<IdentityEntry> = (0..257)
            .map(|index| IdentityEntry {
                id: format!("id:{index:032x}"),
                name: format!("name{index}"),
            })
            .collect();
        assert!(!valid_entries(&entries));
        assert!(valid_entries(&entries[..256]));
    }
}
