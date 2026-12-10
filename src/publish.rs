use std::{
    fs::File,
    io::{self, Write},
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::Path,
    ptr,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_NO_RECALL, FILE_RENAME_INFORMATION,
            FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, NtCreateFile,
            NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_SUCCESS,
            UNICODE_STRING,
        },
        Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DISPOSITION_INFO, FILE_GENERIC_WRITE,
            FileDispositionInfo, SetFileInformationByHandle,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

use crate::local_boundary::{ErrorClass, open_write_parent};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishErrorKind {
    Invalid,
    Collision,
    Blocked,
    Failed,
    Unknown,
}

#[derive(Debug)]
pub struct PublishError {
    pub kind: PublishErrorKind,
    pub reason: &'static str,
}

fn error(kind: PublishErrorKind, reason: &'static str) -> PublishError {
    PublishError { kind, reason }
}

fn failed(reason: &'static str) -> PublishError {
    error(PublishErrorKind::Failed, reason)
}

pub fn publish_new_file(destination: &Path, bytes: &[u8]) -> Result<(), PublishError> {
    publish_with_ops(destination, bytes, &mut WindowsPublish)
}

fn publish_with_ops(
    destination: &Path,
    bytes: &[u8],
    ops: &mut dyn PublishOps,
) -> Result<(), PublishError> {
    let (chain, final_name) = open_write_parent(destination).map_err(boundary_error)?;
    let parent = chain.last().expect("volume root");
    let mut temporary = create_temp_file(parent, ops)?;
    if ops.write_sync(&mut temporary, bytes).is_err() {
        let _ = ops.discard_temp(&temporary);
        return Err(failed("output-write-or-sync-failed"));
    }
    if let Err(rename_error) = ops.rename_no_replace(&temporary, &final_name) {
        let _ = ops.discard_temp(&temporary);
        if rename_error.kind() == io::ErrorKind::AlreadyExists {
            return Err(error(PublishErrorKind::Collision, "destination-exists"));
        }
        return Err(failed("publish-rename-failed"));
    }
    if ops.sync_parent(parent).is_err() {
        return Err(error(
            PublishErrorKind::Unknown,
            "publication-durability-unknown",
        ));
    }
    Ok(())
}

fn boundary_error(boundary: crate::local_boundary::BoundaryError) -> PublishError {
    let kind = match boundary.class {
        ErrorClass::Invalid => PublishErrorKind::Invalid,
        ErrorClass::Blocked => PublishErrorKind::Blocked,
        ErrorClass::Unsupported => PublishErrorKind::Failed,
    };
    error(kind, boundary.reason)
}

trait PublishOps {
    fn create_temp(&mut self, parent: &File, name: &[u16]) -> io::Result<File>;
    fn write_sync(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()>;
    fn discard_temp(&mut self, file: &File) -> io::Result<()>;
    fn rename_no_replace(&mut self, file: &File, name: &[u16]) -> io::Result<()>;
    fn sync_parent(&mut self, parent: &File) -> io::Result<()>;
}

fn create_temp_file(parent: &File, ops: &mut dyn PublishOps) -> Result<File, PublishError> {
    for _ in 0..8 {
        let name = temp_name().map_err(|_| failed("temporary-name-unavailable"))?;
        match ops.create_temp(parent, &name) {
            Ok(file) => return Ok(file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(failed("temporary-file-create-failed")),
        }
    }
    Err(failed("temporary-file-unavailable"))
}

fn temp_name() -> io::Result<Vec<u16>> {
    let mut random = [0u8; 8];
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            random.as_mut_ptr(),
            random.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(io::Error::other("random name unavailable"));
    }
    Ok(
        format!("signet-publish-{:016x}.tmp", u64::from_ne_bytes(random))
            .encode_utf16()
            .collect(),
    )
}

struct WindowsPublish;

impl PublishOps for WindowsPublish {
    fn create_temp(&mut self, parent: &File, name: &[u16]) -> io::Result<File> {
        nt_create_temp(parent, name)
    }

    fn write_sync(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn discard_temp(&mut self, file: &File) -> io::Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        let success = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn rename_no_replace(&mut self, file: &File, name: &[u16]) -> io::Result<()> {
        rename_no_replace(file, name)
    }

    fn sync_parent(&mut self, parent: &File) -> io::Result<()> {
        parent.sync_all()
    }
}

fn nt_create_temp(parent: &File, name: &[u16]) -> io::Result<File> {
    let object_name = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_GENERIC_WRITE | DELETE,
            &attributes,
            &mut status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_NO_RECALL | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null_mut(),
            0,
        )
    };
    if status != STATUS_SUCCESS {
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn rename_no_replace(file: &File, name: &[u16]) -> io::Result<()> {
    let byte_len = size_of::<FILE_RENAME_INFORMATION>() + name.len() * 2;
    let words = byte_len.div_ceil(size_of::<usize>());
    let mut storage = vec![0usize; words];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    unsafe {
        (*info).Anonymous.ReplaceIfExists = 0;
        (*info).RootDirectory = ptr::null_mut();
        (*info).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(name.as_ptr(), (*info).FileName.as_mut_ptr(), name.len());
    }
    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status_block,
            info.cast(),
            byte_len as u32,
            FileRenameInformation,
        )
    };
    if status != STATUS_SUCCESS {
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        fs::File,
        io::{self, Write},
        path::PathBuf,
    };

    use super::{PublishError, PublishErrorKind, PublishOps, publish_with_ops};

    struct FakeOps {
        directory: PathBuf,
        events: Vec<&'static str>,
        fail_write: bool,
        fail_parent_sync: bool,
    }

    impl PublishOps for FakeOps {
        fn create_temp(&mut self, _parent: &File, name: &[u16]) -> io::Result<File> {
            self.events.push("create");
            let name = String::from_utf16(name).unwrap();
            File::create_new(self.directory.join(name))
        }

        fn write_sync(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
            self.events.push("write");
            if self.fail_write {
                return Err(io::Error::other("injected disk failure"));
            }
            file.write_all(bytes)?;
            self.events.push("flush");
            file.sync_all()
        }

        fn discard_temp(&mut self, _file: &File) -> io::Result<()> {
            self.events.push("discard");
            Ok(())
        }

        fn rename_no_replace(&mut self, _file: &File, _name: &[u16]) -> io::Result<()> {
            self.events.push("rename");
            Ok(())
        }

        fn sync_parent(&mut self, _parent: &File) -> io::Result<()> {
            self.events.push("sync-parent");
            if self.fail_parent_sync {
                return Err(io::Error::other("injected parent sync failure"));
            }
            Ok(())
        }
    }

    fn fixture(name: &str) -> PathBuf {
        for attempt in 0..100u32 {
            let path = env::temp_dir().join(format!(
                "signet-publish-unit-{}-{name}-{attempt}",
                std::process::id()
            ));
            if fs::create_dir(&path).is_ok() {
                return path;
            }
        }
        panic!("could not allocate a unique test fixture");
    }

    fn fake_case(
        fail_write: bool,
        fail_parent_sync: bool,
    ) -> (Result<(), PublishError>, Vec<&'static str>) {
        let directory = fixture("ops");
        let destination = directory.join("out.bin");
        let mut ops = FakeOps {
            directory,
            events: Vec::new(),
            fail_write,
            fail_parent_sync,
        };
        let result = publish_with_ops(&destination, b"synthetic", &mut ops);
        (result, ops.events.clone())
    }

    #[test]
    fn successful_publication_orders_write_flush_and_rename_before_directory_sync() {
        let (result, events) = fake_case(false, false);
        assert!(result.is_ok());
        assert_eq!(events.join(","), "create,write,flush,rename,sync-parent");
    }

    #[test]
    fn injected_disk_failure_stops_before_rename_and_requests_temp_discard() {
        let (result, events) = fake_case(true, false);
        let error = result.unwrap_err();
        assert_eq!(error.kind, PublishErrorKind::Failed);
        assert_eq!(error.reason, "output-write-or-sync-failed");
        assert_eq!(events, ["create", "write", "discard"]);
    }

    #[test]
    fn post_rename_sync_failure_is_unknown_and_never_reported_as_success() {
        let (result, events) = fake_case(false, true);
        let error = result.unwrap_err();
        assert_eq!(error.kind, PublishErrorKind::Unknown);
        assert_eq!(error.reason, "publication-durability-unknown");
        assert_eq!(events.join(","), "create,write,flush,rename,sync-parent");
    }
}
