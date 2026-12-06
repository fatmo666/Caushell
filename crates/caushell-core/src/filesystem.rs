use caushell_runner::{ExecutionAccountHome, FilesystemView};
use caushell_types::FilesystemEntry;

pub struct LocalFilesystem;

impl FilesystemView for LocalFilesystem {
    fn execution_filesystem_identity(&self) -> Option<caushell_types::ExecutionFilesystemIdentity> {
        caushell_types::ExecutionFilesystemIdentity::current_process()
    }

    fn runtime_file(&self, path: &str) -> caushell_types::RuntimeFileObservation {
        crate::runtime_file::read(path)
    }
    fn execution_account(&self) -> Option<caushell_types::RuntimeAccount> {
        #[cfg(unix)]
        {
            Some(caushell_types::RuntimeAccount {
                uid: unsafe { libc::getuid() },
                euid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getgid() },
                egid: unsafe { libc::getegid() },
            })
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
    #[cfg(unix)]
    fn execution_account_home(&self) -> ExecutionAccountHome {
        use std::{ffi::CStr, mem::MaybeUninit, ptr};

        let mut passwd = MaybeUninit::<libc::passwd>::uninit();
        let mut buffer = [0_u8; 16 * 1024];
        let mut result = ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status != 0 {
            return ExecutionAccountHome::Unknown;
        }
        if result.is_null() {
            return ExecutionAccountHome::Absent;
        }
        let path = unsafe { passwd.assume_init() }.pw_dir;
        if path.is_null() {
            return ExecutionAccountHome::Absent;
        }
        match unsafe { CStr::from_ptr(path) }.to_str() {
            Ok("") => ExecutionAccountHome::Absent,
            Ok(path) if path.starts_with('/') => ExecutionAccountHome::Present(path.into()),
            _ => ExecutionAccountHome::Unknown,
        }
    }
    fn read_directory(
        &self,
        path: &str,
        limits: caushell_types::DirectoryReadLimits,
    ) -> caushell_runner::DirectoryRead {
        crate::directory::read(path, limits)
    }
    fn read_file(&self, path: &str, byte_limit: usize) -> caushell_runner::FileContentRead {
        crate::file_content::read(path, byte_limit)
    }
    fn source(&self) -> caushell_types::FilesystemObservationSource {
        caushell_types::FilesystemObservationSource::CurrentProcess
    }
    #[cfg(target_os = "linux")]
    fn has_controlling_terminal_device(&self) -> bool {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        std::fs::symlink_metadata(caushell_query::IoTargetQuery::CONTROLLING_TERMINAL_PATH)
            .is_ok_and(|metadata| {
                let device = metadata.rdev() as libc::dev_t;
                metadata.file_type().is_char_device()
                    && libc::major(device) == 5
                    && libc::minor(device) == 0
            })
    }
    fn is_regular_file(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
    }
    #[cfg(unix)]
    fn regular_file_identity(&self, path: &str) -> Option<caushell_types::FileContentIdentity> {
        let metadata = std::fs::metadata(path).ok()?;
        metadata
            .is_file()
            .then(|| caushell_types::FileContentIdentity::from_metadata(&metadata))
    }
    fn entry(&self, path: &str) -> FilesystemEntry {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => match std::fs::read_link(path) {
                Ok(target) => match target.to_str() {
                    Some(target) => FilesystemEntry::Symlink {
                        target: target.into(),
                    },
                    None => FilesystemEntry::Unavailable {
                        reason: "non-UTF-8 link target".into(),
                    },
                },
                Err(error) => FilesystemEntry::Unavailable {
                    reason: error.to_string(),
                },
            },
            Ok(metadata) if metadata.is_dir() => FilesystemEntry::Directory,
            Ok(_) => FilesystemEntry::File,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => FilesystemEntry::Missing,
            Err(error) => FilesystemEntry::Unavailable {
                reason: error.to_string(),
            },
        }
    }
}
