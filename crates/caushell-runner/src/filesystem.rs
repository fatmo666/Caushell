use caushell_types::FilesystemEntry;

#[derive(Clone, Default)]
pub(crate) struct FilesystemViewHandle(Option<std::sync::Arc<dyn FilesystemView>>);

impl FilesystemViewHandle {
    pub fn new(view: std::sync::Arc<dyn FilesystemView>) -> Self {
        Self(Some(view))
    }
    pub fn view(&self) -> std::sync::Arc<dyn FilesystemView> {
        self.0
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(UnavailableFilesystem))
    }
}

impl std::fmt::Debug for FilesystemViewHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemViewHandle")
            .field("available", &self.0.is_some())
            .finish()
    }
}
impl PartialEq for FilesystemViewHandle {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(left), Some(right)) => std::sync::Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}
impl Eq for FilesystemViewHandle {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionAccountHome {
    Present(String),
    Absent,
    Unknown,
}

pub trait FilesystemView: Send + Sync {
    /// Identifies a live view backed by the execution filesystem.
    fn execution_filesystem_identity(&self) -> Option<caushell_types::ExecutionFilesystemIdentity> {
        None
    }

    /// Optional operator-attested native layout on the private host boundary.
    /// No process probe is permitted; ordinary request transports supply none.
    /// A private owning-executor native inventory entry, not a command probe.
    /// The caller must separately match the current frame's native variant.
    fn git_runtime(&self, _command: &str) -> Option<caushell_types::GitRuntimeLayout> {
        None
    }
    fn pip_runtime(&self, _command: &str) -> Option<caushell_types::PipRuntimeLayout> {
        None
    }
    /// A namespace-side Shell lookup, including its command hash state.
    fn shell_executable(
        &self,
        _command: &str,
        _cwd: &str,
        _shell: caushell_types::ShellKind,
        _path: &caushell_types::ShellEnvironmentValue,
    ) -> Option<caushell_types::ShellExecutableObservation> {
        None
    }
    fn execution_account(&self) -> Option<caushell_types::RuntimeAccount> {
        None
    }
    /// The home recorded for the effective account in this execution namespace.
    /// An environment HOME value does not establish this fact.
    fn execution_account_home(&self) -> ExecutionAccountHome {
        ExecutionAccountHome::Unknown
    }
    fn runtime_file(&self, path: &str) -> caushell_types::RuntimeFileObservation {
        caushell_types::RuntimeFileObservation {
            content: crate::FileContentRead::failed(
                caushell_types::FileContentSource::Unavailable,
                path,
                crate::MAX_RUNTIME_FILE_BYTES,
                caushell_types::FileContentStatus::Unavailable,
                "runtime file digests are not supplied",
            )
            .observation,
            executable: None,
        }
    }
    /// Entries must describe the execution namespace; Missing means observed absence.
    fn source(&self) -> caushell_types::FilesystemObservationSource {
        caushell_types::FilesystemObservationSource::SuppliedView
    }
    fn entry(&self, path: &str) -> FilesystemEntry;
    /// File entries can also represent devices or FIFOs. A view may separately
    /// attest that a resolved pathname names an ordinary file.
    fn is_regular_file(&self, _path: &str) -> bool {
        false
    }
    fn regular_file_identity(&self, _path: &str) -> Option<caushell_types::FileContentIdentity> {
        None
    }
    /// A trusted namespace observation that /dev/tty is Linux character
    /// device 5:0. This does not observe whether the caller has a terminal.
    fn has_controlling_terminal_device(&self) -> bool {
        false
    }
    fn read_directory(
        &self,
        path: &str,
        limits: caushell_types::DirectoryReadLimits,
    ) -> crate::DirectoryRead {
        crate::DirectoryRead::failed(
            self.source(),
            path,
            limits,
            caushell_types::DirectoryReadStatus::Unavailable,
            "directory entries are not supplied by this filesystem view",
        )
    }
    /// Read a namespace-resolved regular file; metadata-only views remain valid.
    fn read_file(&self, path: &str, byte_limit: usize) -> crate::FileContentRead {
        crate::FileContentRead::failed(
            caushell_types::FileContentSource::Unavailable,
            path,
            byte_limit,
            caushell_types::FileContentStatus::Unavailable,
            "file contents are not supplied by this filesystem view",
        )
    }
}

pub struct UnavailableFilesystem;

impl FilesystemView for UnavailableFilesystem {
    fn source(&self) -> caushell_types::FilesystemObservationSource {
        caushell_types::FilesystemObservationSource::Unavailable
    }
    fn entry(&self, _path: &str) -> FilesystemEntry {
        FilesystemEntry::Unavailable {
            reason: "no filesystem view supplied".into(),
        }
    }
}
