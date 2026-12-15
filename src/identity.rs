use std::{
    env,
    fs::{File, OpenOptions},
    io::{Read, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr, thread,
    time::Duration,
};

use caseless::Caseless;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use windows_sys::Win32::{
    Foundation::{ERROR_SHARING_VIOLATION, STATUS_SUCCESS},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_RENAME_INFO, FileRenameInfoEx,
        SetFileInformationByHandle,
    },
    System::WindowsProgramming::{
        FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
    },
};

use crate::local_boundary::open_read_only;

pub const CATALOG_SCHEMA: &str = "signet.identity-catalog.v1";
const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
const MAX_IDENTITIES: usize = 256;
const LOCK_ATTEMPTS: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogError {
    LocationUnavailable,
    InvalidName,
    DuplicateName,
    IdentityNotFound,
    Busy,
    Unavailable,
    WriteUnknown,
    ConsoleUnavailable,
    OperationFailed,
    Io,
}

impl CatalogError {
    pub fn code(self) -> &'static str {
        match self {
            Self::LocationUnavailable => "catalog-location-unavailable",
            Self::InvalidName => "invalid-name",
            Self::DuplicateName => "duplicate-name",
            Self::IdentityNotFound => "identity-not-found",
            Self::Busy => "catalog-busy",
            Self::Unavailable => "catalog-unavailable",
            Self::WriteUnknown => "catalog-write-unknown",
            Self::ConsoleUnavailable => "private-console-unavailable",
            Self::OperationFailed => "catalog-operation-failed",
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

#[derive(Serialize, Deserialize)]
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
    let _lock = open_lock(directory, false)?;
    load_catalog(directory)
}

pub fn create(directory: &Path, name: &str) -> Result<IdentityEntry, CatalogError> {
    if !valid_name(name) {
        return Err(CatalogError::InvalidName);
    }
    let _lock = lock_for_write(directory)?;
    let mut entries = load_catalog(directory)?;
    if entries.iter().any(|entry| same_name(&entry.name, name)) {
        return Err(CatalogError::DuplicateName);
    }
    let mut entry = new_entry(&entries)?;
    entry.name = name.to_string();
    entries.push(entry.clone());
    write_catalog(directory, &entries)?;
    Ok(entry)
}

/// Remove one catalog identity by opaque ID. Vault links and token
/// credentials are a separate store and are never touched here — the
/// private UI coordinates both removals explicitly.
pub fn remove(directory: &Path, id: &str) -> Result<(), CatalogError> {
    let _lock = lock_for_write(directory)?;
    let mut entries = load_catalog(directory)?;
    let Some(index) = entries.iter().position(|entry| entry.id == id) else {
        return Err(CatalogError::IdentityNotFound);
    };
    entries.remove(index);
    write_catalog(directory, &entries)
}

pub fn rename(directory: &Path, id: &str, new_name: &str) -> Result<IdentityEntry, CatalogError> {
    if !valid_name(new_name) {
        return Err(CatalogError::InvalidName);
    }
    let _lock = lock_for_write(directory)?;
    let mut entries = load_catalog(directory)?;
    let Some(index) = entries.iter().position(|entry| entry.id == id) else {
        return Err(CatalogError::IdentityNotFound);
    };
    if entries
        .iter()
        .enumerate()
        .any(|(other, entry)| other != index && same_name(&entry.name, new_name))
    {
        return Err(CatalogError::DuplicateName);
    }
    entries[index].name = new_name.to_string();
    write_catalog(directory, &entries)?;
    Ok(entries[index].clone())
}

fn load_catalog(directory: &Path) -> Result<Vec<IdentityEntry>, CatalogError> {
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

fn write_catalog(directory: &Path, entries: &[IdentityEntry]) -> Result<(), CatalogError> {
    if !valid_entries(entries) {
        return Err(CatalogError::OperationFailed);
    }
    validate_catalog_path(directory)?;
    let catalog = CatalogFile {
        schema_version: CATALOG_SCHEMA.to_string(),
        identities: entries.to_vec(),
    };
    let bytes = serde_json::to_vec(&catalog).map_err(|_| CatalogError::OperationFailed)?;
    let temporary = directory.join("identity-catalog.tmp");
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temporary)
            .map_err(|_| CatalogError::Io)?;
        let attributes = file
            .metadata()
            .map_err(|_| CatalogError::Io)?
            .file_attributes();
        if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(CatalogError::Unavailable);
        }
        file.write_all(&bytes).map_err(|_| CatalogError::Io)?;
        file.sync_all().map_err(|_| CatalogError::Io)?;
        publish_file(&file, &catalog_file(directory))?;
    }
    Ok(())
}

fn publish_file(file: &File, target: &Path) -> Result<(), CatalogError> {
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let name_bytes = (name.len() * 2) as u32;
    let size = size_of::<FILE_RENAME_INFO>() + name_bytes as usize;
    let mut storage = vec![0u64; size.div_ceil(size_of::<u64>())];
    let info = storage.as_mut_ptr() as *mut FILE_RENAME_INFO;
    let published = unsafe {
        (*info).Anonymous.Flags =
            FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
        (*info).RootDirectory = ptr::null_mut();
        (*info).FileNameLength = name_bytes;
        ptr::copy_nonoverlapping(name.as_ptr(), (*info).FileName.as_mut_ptr(), name.len());
        SetFileInformationByHandle(
            file.as_raw_handle() as _,
            FileRenameInfoEx,
            storage.as_ptr() as _,
            size as u32,
        )
    };
    if published == 0 {
        return Err(CatalogError::WriteUnknown);
    }
    Ok(())
}

fn validate_catalog_path(directory: &Path) -> Result<(), CatalogError> {
    match open_read_only(&catalog_file(directory)) {
        Ok(_) => Ok(()),
        Err(error) if error.reason == "path-not-found" => Ok(()),
        Err(_) => Err(CatalogError::Unavailable),
    }
}

fn lock_for_write(directory: &Path) -> Result<File, CatalogError> {
    // Directory creation is idempotent and safe before locking; catalog
    // path validation is NOT — it must happen inside the critical
    // section, otherwise it can collide with another writer's in-flight
    // publish and surface a spurious sharing-violation as Unavailable.
    std::fs::create_dir_all(directory).map_err(|_| CatalogError::Io)?;
    let lock = open_lock(directory, true)?.ok_or(CatalogError::OperationFailed)?;
    validate_catalog_path(directory)?;
    Ok(lock)
}

fn open_lock(directory: &Path, create: bool) -> Result<Option<File>, CatalogError> {
    let path = directory.join("identity-catalog.lock");
    for _ in 0..LOCK_ATTEMPTS {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        if create {
            options.create(true);
        }
        match options.open(&path) {
            Ok(file) => {
                let attributes = file
                    .metadata()
                    .map_err(|_| CatalogError::Io)?
                    .file_attributes();
                if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    return Err(CatalogError::Unavailable);
                }
                return Ok(Some(file));
            }
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => {
                return Ok(None);
            }
            Err(_) => return Err(CatalogError::Io),
        }
    }
    Err(CatalogError::Busy)
}

fn new_entry(entries: &[IdentityEntry]) -> Result<IdentityEntry, CatalogError> {
    for _ in 0..8 {
        let id = random_id()?;
        if !entries.iter().any(|entry| entry.id == id) {
            return Ok(IdentityEntry {
                id,
                name: String::new(),
            });
        }
    }
    Err(CatalogError::OperationFailed)
}

pub(crate) fn random_id() -> Result<String, CatalogError> {
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(CatalogError::OperationFailed);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::from("id:");
    for byte in bytes {
        id.push(HEX[(byte >> 4) as usize] as char);
        id.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(id)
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
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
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
    use super::{
        CatalogError, IdentityEntry, create, list, rename, same_name, valid_entries, valid_id,
        valid_name,
    };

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

    fn fixture(name: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "signet-identity-test-{}-{name}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn create_list_duplicate_rejection_and_rename_preserve_ids() {
        let directory = fixture("lifecycle");
        let personal = create(&directory, "Personal").unwrap();
        let business = create(&directory, "Business").unwrap();
        assert!(valid_id(&personal.id));
        assert!(valid_id(&business.id));
        assert_ne!(personal.id, business.id);
        assert_eq!(
            create(&directory, "PERSONAL"),
            Err(CatalogError::DuplicateName)
        );

        let renamed = rename(&directory, &personal.id, "Café").unwrap();
        assert_eq!(renamed.id, personal.id);
        assert_eq!(renamed.name, "Café");
        let entries = list(&directory).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|entry| entry.id == personal.id));
        assert_eq!(
            rename(&directory, "id:00000000000000000000000000000000", "Unused"),
            Err(CatalogError::IdentityNotFound)
        );
    }

    #[test]
    fn malformed_catalog_is_not_recreated_or_overwritten() {
        let directory = fixture("malformed");
        let file = directory.join("identity-catalog.json");
        std::fs::write(&file, br#"{"schema_version":"other","identities":[]}"#).unwrap();
        assert_eq!(
            create(&directory, "Personal"),
            Err(CatalogError::Unavailable)
        );
        assert_eq!(
            std::fs::read(&file).unwrap(),
            br#"{"schema_version":"other","identities":[]}"#
        );
    }

    #[test]
    fn concurrent_creates_are_serialized() {
        let directory = fixture("concurrent");
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let directory = &directory;
                scope.spawn(move || {
                    for item in 0..5 {
                        // Windows file sharing has no fairness guarantee:
                        // under contention Busy is an honest transient
                        // outcome, and the correct caller behavior is a
                        // bounded retry — exactly what a user-facing flow
                        // does. What must NEVER happen is corruption,
                        // duplication or false success.
                        let name = format!("worker{worker}-{item}");
                        let mut attempts = 0;
                        loop {
                            match create(directory, &name) {
                                Ok(_) => break,
                                Err(CatalogError::Busy) if attempts < 50 => {
                                    attempts += 1;
                                    std::thread::sleep(std::time::Duration::from_millis(50));
                                }
                                Err(error) => panic!("create failed honestly: {error:?}"),
                            }
                        }
                    }
                });
            }
        });
        let entries = list(&directory).unwrap();
        assert_eq!(entries.len(), 20);
        let mut ids: Vec<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 20);
    }

    #[test]
    fn externally_held_lock_blocks_mutation_and_listing() {
        use std::os::windows::fs::OpenOptionsExt;

        let directory = fixture("locked");
        create(&directory, "Personal").unwrap();
        let _guard = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(directory.join("identity-catalog.lock"))
            .unwrap();
        assert_eq!(create(&directory, "Business"), Err(CatalogError::Busy));
        assert_eq!(list(&directory), Err(CatalogError::Busy));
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
