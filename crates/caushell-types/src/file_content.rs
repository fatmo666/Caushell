use serde::{Deserialize, Serialize};

/// Filesystem view observed from a native execution context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFilesystemIdentity {
    root: [u64; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mount_namespace: Option<[u64; 2]>,
}

impl ExecutionFilesystemIdentity {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn current_process() -> Option<Self> {
        use std::os::unix::fs::MetadataExt;

        let identity = |path| {
            let metadata = std::fs::metadata(path).ok()?;
            Some([metadata.dev(), metadata.ino()])
        };
        #[cfg(target_os = "linux")]
        let mount_namespace = Some(identity("/proc/self/ns/mnt")?);
        #[cfg(target_os = "macos")]
        let mount_namespace = None;
        Some(Self {
            root: identity("/")?,
            mount_namespace,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn current_process() -> Option<Self> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileContentSource {
    CurrentProcess,
    SuppliedView,
    Graph,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileContentStatus {
    Complete,
    Ranges,
    Missing,
    Unreadable,
    NonRegular,
    TooLarge,
    Changed,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContentIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_seconds: i64,
    pub modified_nanos: i64,
    pub changed_seconds: i64,
    pub changed_nanos: i64,
}

#[cfg(unix)]
impl FileContentIdentity {
    pub fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanos: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanos: metadata.ctime_nsec(),
        }
    }
}

/// The payload remains in the reader; persisted observations contain no bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContentObservation {
    pub source: FileContentSource,
    pub path: String,
    pub status: FileContentStatus,
    pub byte_limit: usize,
    pub bytes_observed: usize,
    pub sha256: Option<String>,
    pub identity: Option<FileContentIdentity>,
    pub detail: Option<String>,
}
