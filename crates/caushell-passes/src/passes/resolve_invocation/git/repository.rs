//! Evidence-valued discovery. Failure to prove absence is never NotRepository.
use super::*;
use caushell_types::FilesystemEntry;

#[derive(Clone, Debug)]
pub(super) enum Repository {
    WorkTree(String),
    Bare(String),
    Absent,
    Unknown,
}
pub(super) fn discover(inputs: &mut Inputs<'_>, cwd: &str) -> Repository {
    let mut path = cwd.to_owned();
    let mut candidate = None;
    // Searching past a native ceiling/mount is a conservative superset. Only
    // absence through the filesystem root is a negative certificate. Symlinks
    // and same-action namespace changes pass through Inputs::entry.
    for _ in 0..32 {
        let dot = crate::path::join_shell_path(&path, ".git");
        match inputs.entry(&dot) {
            FilesystemEntry::Directory | FilesystemEntry::File => {
                // A marker may be rejected by native Git. Keep looking so it
                // cannot hide a different repository whose config could load.
                if candidate
                    .replace(Repository::WorkTree(path.clone()))
                    .is_some()
                {
                    return Repository::Unknown;
                }
            }
            FilesystemEntry::Missing => (),
            _ => return Repository::Unknown,
        }
        // Bare repositories do not have a .git marker. A missing HEAD rules
        // them out independently of object-directory environment overrides.
        match inputs.entry_with_access(
            &crate::path::join_shell_path(&path, "HEAD"),
            PathTargetAccess::Entry,
        ) {
            FilesystemEntry::Missing => (),
            FilesystemEntry::File | FilesystemEntry::Symlink { .. } => {
                if inputs.entry(&crate::path::join_shell_path(&path, "objects"))
                    == FilesystemEntry::Directory
                    && inputs.entry(&crate::path::join_shell_path(&path, "refs"))
                        == FilesystemEntry::Directory
                {
                    if candidate.replace(Repository::Bare(path.clone())).is_some() {
                        return Repository::Unknown;
                    }
                } else {
                    return Repository::Unknown;
                }
            }
            _ => return Repository::Unknown,
        }
        if path == "/" {
            return candidate.unwrap_or(Repository::Absent);
        }
        path = path
            .rsplit_once('/')
            .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p })
            .into();
    }
    Repository::Unknown
}
