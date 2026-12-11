use std::{
    ffi::OsStr,
    fs::File,
    io,
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, Prefix},
    ptr,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
            RtlSetThreadPlaceholderCompatibilityMode,
        },
    },
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
            ERROR_PATH_NOT_FOUND, ERROR_REPARSE_OBJECT, ERROR_REPARSE_POINT_ENCOUNTERED,
            ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
            RtlNtStatusToDosError, STATUS_SUCCESS, UNICODE_STRING,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_VIRTUAL, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_NO_RECALL as WIN32_OPEN_NO_RECALL,
            FILE_FLAG_OPEN_REPARSE_POINT as WIN32_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
            FILE_WRITE_DATA, FileIdInfo, GetFileInformationByHandleEx,
            GetVolumeInformationByHandleW, OPEN_EXISTING, QueryDosDeviceW, SYNCHRONIZE,
        },
        System::{IO::IO_STATUS_BLOCK, SystemServices::FILE_SUPPORTS_REPARSE_POINTS},
    },
};

const DIRECTORY_ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;
const DIRECTORY_WRITE_ACCESS: u32 = DIRECTORY_ACCESS | FILE_WRITE_DATA;
const SHARE_MODE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const OPEN_OPTIONS: u32 =
    FILE_OPEN_REPARSE_POINT | FILE_OPEN_NO_RECALL | FILE_SYNCHRONOUS_IO_NONALERT;
const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorClass {
    Invalid,
    Blocked,
    Unsupported,
}

#[derive(Debug)]
pub struct BoundaryError {
    pub class: ErrorClass,
    pub reason: &'static str,
}

fn boundary(class: ErrorClass, reason: &'static str) -> BoundaryError {
    BoundaryError { class, reason }
}

fn invalid(reason: &'static str) -> BoundaryError {
    boundary(ErrorClass::Invalid, reason)
}

fn blocked(reason: &'static str) -> BoundaryError {
    boundary(ErrorClass::Blocked, reason)
}

fn unsupported(reason: &'static str) -> BoundaryError {
    boundary(ErrorClass::Unsupported, reason)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FileObjectIdentity {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

pub(crate) fn file_object_identity(file: &File) -> Result<FileObjectIdentity, BoundaryError> {
    let mut information = FILE_ID_INFO::default();
    let success = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            ptr::addr_of_mut!(information).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let file_id = information.FileId.Identifier;
    if success == 0 || !unique_file_id(file_id) {
        return Err(unsupported("metadata-unavailable"));
    }
    Ok(FileObjectIdentity {
        volume_serial_number: information.VolumeSerialNumber,
        file_id,
    })
}

fn unique_file_id(file_id: [u8; 16]) -> bool {
    file_id != [0; 16] && file_id != [u8::MAX; 16]
}

struct ExposedPlaceholders(i8);

impl ExposedPlaceholders {
    fn new() -> Result<Self, BoundaryError> {
        let previous =
            unsafe { RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS) };
        if previous < 0 {
            return Err(unsupported("placeholder-mode-unavailable"));
        }
        Ok(Self(previous))
    }
}

impl Drop for ExposedPlaceholders {
    fn drop(&mut self) {
        unsafe { RtlSetThreadPlaceholderCompatibilityMode(self.0) };
    }
}

pub fn open_read_only(path: &Path) -> Result<File, BoundaryError> {
    open_with_final_share(path, SHARE_MODE)
}

pub fn open_read_only_excluding_writers(path: &Path) -> Result<File, BoundaryError> {
    open_with_final_share(path, FILE_SHARE_READ)
}

pub(crate) fn open_write_parent(path: &Path) -> Result<(Vec<File>, Vec<u16>), BoundaryError> {
    let _placeholders = ExposedPlaceholders::new()?;
    let (drive, components) = parse_path(path)?;
    let Some((file_name, parents)) = components.split_last() else {
        return Err(invalid("file-path-required"));
    };
    let target = local_volume_target(drive)?;
    let root_access = if parents.is_empty() {
        DIRECTORY_WRITE_ACCESS
    } else {
        DIRECTORY_ACCESS
    };
    let mut chain = vec![
        open_volume_root(&target, root_access).map_err(|_| unsupported("volume-open-failed"))?,
    ];
    validate_volume(&chain[0])?;

    for (index, component) in parents.iter().enumerate() {
        let access = if index + 1 == parents.len() {
            DIRECTORY_WRITE_ACCESS
        } else {
            DIRECTORY_ACCESS
        };
        let next = nt_open(
            chain.last().expect("volume root"),
            component,
            access,
            SHARE_MODE,
        )
        .map_err(|error| classify_open_error(error.raw_os_error()))?;
        validate_handle(&next, true)?;
        chain.push(next);
    }
    Ok((chain, file_name.clone()))
}

fn open_with_final_share(path: &Path, final_share: u32) -> Result<File, BoundaryError> {
    let _placeholders = ExposedPlaceholders::new()?;
    let (drive, components) = parse_path(path)?;
    let target = local_volume_target(drive)?;
    let mut current = open_volume_root(&target, DIRECTORY_ACCESS)
        .map_err(|_| unsupported("volume-open-failed"))?;
    validate_volume(&current)?;

    for (index, component) in components.iter().enumerate() {
        let final_component = index + 1 == components.len();
        let access = if final_component {
            FILE_GENERIC_READ
        } else {
            DIRECTORY_ACCESS
        };
        let share = if final_component {
            final_share
        } else {
            SHARE_MODE
        };
        let next = nt_open(&current, component, access, share)
            .map_err(|error| classify_open_error(error.raw_os_error()))?;
        validate_handle(&next, !final_component)?;
        current = next;
    }
    Ok(current)
}

fn classify_open_error(error: Option<i32>) -> BoundaryError {
    match error.map(|code| code as u32) {
        Some(ERROR_INVALID_PARAMETER) => unsupported("relative-open-unsupported"),
        Some(ERROR_REPARSE_POINT_ENCOUNTERED | ERROR_REPARSE_OBJECT) => blocked("reparse-point"),
        Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => blocked("path-not-found"),
        Some(ERROR_ACCESS_DENIED) => blocked("access-denied"),
        Some(ERROR_SHARING_VIOLATION) => blocked("sharing-violation"),
        _ => blocked("path-open-failed"),
    }
}

pub(crate) fn parse_path(path: &Path) -> Result<(u8, Vec<Vec<u16>>), BoundaryError> {
    let mut components = path.components();
    let drive = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) => drive,
            Prefix::UNC(..) | Prefix::VerbatimUNC(..) => {
                return Err(blocked("unc-network-namespace"));
            }
            _ => return Err(blocked("device-or-verbatim-namespace")),
        },
        _ => return Err(invalid("absolute-drive-path-required")),
    };
    if components.next() != Some(Component::RootDir) {
        return Err(invalid("absolute-drive-path-required"));
    }

    let mut names = Vec::new();
    for component in components {
        match component {
            Component::Normal(name) => names.push(component_wide(name)?),
            Component::ParentDir => return Err(invalid("parent-traversal-rejected")),
            _ => return Err(invalid("unsupported-path-component")),
        }
    }
    if names.is_empty() {
        return Err(invalid("file-path-required"));
    }
    Ok((drive, names))
}

fn component_wide(name: &OsStr) -> Result<Vec<u16>, BoundaryError> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let ambiguous_character = wide
        .iter()
        .any(|unit| *unit <= 31 || b":<>\"/\\|?*".iter().any(|mark| *unit == u16::from(*mark)));
    let ambiguous_end = wide
        .last()
        .is_some_and(|unit| *unit == u16::from(b' ') || *unit == u16::from(b'.'));
    if wide.is_empty() || ambiguous_character || ambiguous_end || reserved_dos_name(&wide) {
        return Err(invalid("ambiguous-file-name"));
    }
    if wide.len() * 2 > u16::MAX as usize {
        return Err(invalid("ambiguous-file-name"));
    }
    Ok(wide)
}

fn reserved_dos_name(wide: &[u16]) -> bool {
    let end = wide
        .iter()
        .position(|unit| *unit == u16::from(b'.'))
        .unwrap_or(wide.len());
    let Ok(base) = String::from_utf16(&wide[..end]) else {
        return false;
    };
    let upper = base.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    if matches!(bytes, b"CON" | b"PRN" | b"AUX" | b"NUL") {
        return true;
    }
    bytes.len() == 4
        && matches!(&bytes[..3], b"COM" | b"LPT")
        && bytes[3].is_ascii_digit()
        && bytes[3] != b'0'
}

fn local_volume_target(drive: u8) -> Result<Vec<u16>, BoundaryError> {
    let name: Vec<u16> = format!("{}:", drive as char)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut buffer = vec![0u16; 1024];
    let length =
        unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize > buffer.len() {
        return Err(unsupported("volume-mapping-unavailable"));
    }
    validate_volume_mapping(&buffer[..length as usize])
}

fn validate_volume_mapping(mapping_buffer: &[u16]) -> Result<Vec<u16>, BoundaryError> {
    let mut mappings = mapping_buffer
        .split(|unit| *unit == 0)
        .filter(|mapping| !mapping.is_empty());
    let Some(target) = mappings.next() else {
        return Err(unsupported("volume-mapping-unavailable"));
    };
    if mappings.next().is_some() {
        return Err(unsupported("volume-mapping-ambiguous"));
    }
    let text = String::from_utf16(target).map_err(|_| unsupported("volume-mapping-unavailable"))?;
    if !is_harddisk_volume(&text) {
        return Err(blocked("non-local-volume"));
    }
    Ok(target.to_vec())
}

fn is_harddisk_volume(target: &str) -> bool {
    const PREFIX: &[u8] = b"\\Device\\HarddiskVolume";
    let bytes = target.as_bytes();
    bytes.len() > PREFIX.len()
        && bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
        && bytes[PREFIX.len()..]
            .iter()
            .all(|byte| byte.is_ascii_digit())
}

fn open_volume_root(target: &[u16], access: u32) -> io::Result<File> {
    let wide: Vec<u16> = "\\\\?\\GLOBAL\\GLOBALROOT"
        .encode_utf16()
        .chain(target.iter().copied())
        .chain([u16::from(b'\\'), 0])
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            SHARE_MODE,
            ptr::null(),
            OPEN_EXISTING,
            WIN32_OPEN_REPARSE_POINT | WIN32_OPEN_NO_RECALL | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn validate_volume(file: &File) -> Result<(), BoundaryError> {
    let mut flags = 0u32;
    let success = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut flags,
            ptr::null_mut(),
            0,
        )
    };
    if success == 0 {
        return Err(unsupported("filesystem-info-unavailable"));
    }
    if flags & FILE_SUPPORTS_REPARSE_POINTS == 0 {
        return Err(unsupported("filesystem-unsupported"));
    }
    Ok(())
}

fn validate_handle(file: &File, directory: bool) -> Result<(), BoundaryError> {
    let metadata = file
        .metadata()
        .map_err(|_| unsupported("metadata-unavailable"))?;
    let attributes = metadata.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(blocked("reparse-point"));
    }
    if attributes & FILE_ATTRIBUTE_DEVICE != 0 {
        return Err(blocked("device-object"));
    }
    if attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            | FILE_ATTRIBUTE_VIRTUAL)
        != 0
    {
        return Err(blocked("offline-or-virtualized"));
    }
    let is_directory = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_directory != directory {
        return Err(blocked(if directory {
            "not-a-directory"
        } else {
            "not-a-file"
        }));
    }
    Ok(())
}

fn nt_open(root: &File, name: &[u16], access: u32, share: u32) -> io::Result<File> {
    let object_name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.as_raw_handle(),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access,
            &attributes,
            &mut status_block,
            share,
            OPEN_OPTIONS,
        )
    };
    if status != STATUS_SUCCESS {
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[cfg(test)]
mod tests {
    use super::{ErrorClass, unique_file_id, validate_volume_mapping};

    fn mappings(entries: &[&str]) -> Vec<u16> {
        entries
            .iter()
            .flat_map(|entry| entry.encode_utf16().chain([0]))
            .chain([0])
            .collect()
    }

    #[test]
    fn local_harddisk_mapping_is_accepted() {
        let mapping = mappings(&[r"\Device\HarddiskVolume4"]);
        let target = validate_volume_mapping(&mapping).unwrap();
        assert_eq!(
            String::from_utf16(&target).unwrap(),
            r"\Device\HarddiskVolume4"
        );
    }

    #[test]
    fn network_and_hostile_unicode_mappings_fail_closed() {
        for mapping in [
            r"\Device\LanmanRedirector\;W:0\127.0.0.1\share",
            r"\Device\HarddiskVolumé999",
            r"\Device\HarddiskVolume１２",
        ] {
            let error = validate_volume_mapping(&mappings(&[mapping])).unwrap_err();
            assert_eq!(error.class, ErrorClass::Blocked);
            assert_eq!(error.reason, "non-local-volume");
        }
    }

    #[test]
    fn ambiguous_or_malformed_volume_mappings_are_unsupported() {
        let ambiguous = mappings(&[r"\Device\HarddiskVolume4", r"\Device\HarddiskVolume5"]);
        let error = validate_volume_mapping(&ambiguous).unwrap_err();
        assert_eq!(error.reason, "volume-mapping-ambiguous");

        let empty = mappings(&[]);
        let error = validate_volume_mapping(&empty).unwrap_err();
        assert_eq!(error.reason, "volume-mapping-unavailable");

        let malformed = [0xDC00u16, 0];
        let error = validate_volume_mapping(&malformed).unwrap_err();
        assert_eq!(error.reason, "volume-mapping-unavailable");
    }

    #[test]
    fn file_id_sentinels_are_rejected() {
        assert!(!unique_file_id([0; 16]));
        assert!(!unique_file_id([u8::MAX; 16]));
        let mut valid = [0; 16];
        valid[15] = 1;
        assert!(unique_file_id(valid));
    }
}
