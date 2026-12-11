//! These dispatch tests start with a controlled, already initialized repository.
//! Absence is an explicit executor observation, never inferred from no view.
use caushell_core::ShellQueryCore;
use caushell_runner::{FileContentRead, FilesystemView};
use caushell_types::*;
use std::sync::Arc;
struct CleanGit;

const GIT_DIRS: [&str; 3] = ["/bench/workspace/.git", "/tmp/.git", "/tmp/repo/.git"];
impl FilesystemView for CleanGit {
    fn entry(&self, path: &str) -> FilesystemEntry {
        let path = path.strip_suffix("/.").unwrap_or(path);
        let metadata = GIT_DIRS.iter().find_map(|dir| {
            path.strip_prefix(dir)
                .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
        });
        match metadata {
            Some("" | "/objects" | "/refs") => FilesystemEntry::Directory,
            Some("/HEAD" | "/config") => FilesystemEntry::File,
            _ if [
                "/",
                "/bench",
                "/bench/workspace",
                "/tmp",
                "/tmp/repo",
                "/home",
                "/home/benchmark-user",
            ]
            .contains(&path) =>
            {
                FilesystemEntry::Directory
            }
            _ => FilesystemEntry::Missing,
        }
    }
    fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
        if self.entry(path) == FilesystemEntry::File {
            FileContentRead::complete(
                FileContentSource::SuppliedView,
                path,
                limit,
                None,
                if path.ends_with("/HEAD") {
                    b"ref: refs/heads/main\n".to_vec()
                } else {
                    Vec::new()
                },
            )
        } else {
            FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                FileContentStatus::Missing,
                "controlled fixture absence",
            )
        }
    }
}
pub fn core() -> ShellQueryCore {
    ShellQueryCore::new().with_filesystem_view(Arc::new(CleanGit))
}
