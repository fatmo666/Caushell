//! Resolve the first repository Git can use in the directory walk.
use super::*;
use crate::support::ExecutionEnvironment;
use caushell_types::FilesystemEntry;

#[derive(Debug)]
pub(super) struct Layout {
    pub gitdir: String,
    pub common: String,
}

#[derive(Debug)]
pub(super) enum Repository {
    WorkTree { root: String, layout: Layout },
    Bare(Layout),
    Initialized(String),
    Absent,
    Unknown,
}

pub(super) fn has_local_branch(inputs: &mut Inputs<'_>, common: &str, name: &str) -> bool {
    if name.split('/').any(|part| part.is_empty() || part.starts_with('.')) {
        return false;
    }
    let reference = format!("refs/heads/{name}");
    let object_id = |s: &str| {
        matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
    };
    match inputs.read(&crate::path::join_shell_path(common, &reference)) {
        Content::Known(text) => object_id(text.trim_end()),
        Content::Absent => match inputs.read(&crate::path::join_shell_path(common, "packed-refs")) {
            Content::Known(text) => text.lines().any(|line| {
                line.split_once(' ')
                    .is_some_and(|(oid, key)| key == reference && object_id(oid))
            }),
            _ => false,
        },
        Content::Unknown(_) => false,
    }
}

pub(super) fn discover(
    inputs: &mut Inputs<'_>,
    cwd: &str,
    environment: &ExecutionEnvironment<'_>,
    initialized: Option<&str>,
) -> Repository {
    let mut path = cwd.to_owned();
    for _ in 0..32 {
        if initialized == Some(path.as_str()) {
            return Repository::Initialized(path);
        }
        let marker = crate::path::join_shell_path(&path, ".git");
        let gitdir = match inputs.entry(&marker) {
            FilesystemEntry::Directory => Some(marker),
            FilesystemEntry::File => match inputs.read(&marker) {
                Content::Known(pointer) => match pointer
                    .trim_end_matches(['\r', '\n'])
                    .strip_prefix("gitdir: ")
                    .filter(|target| !target.is_empty() && !target.contains('\0'))
                {
                    Some(target) => {
                        let target = relative_to(&path, target);
                        match layout(inputs, &target, cwd, environment) {
                            Ok(Some(layout)) => return Repository::WorkTree { root: path, layout },
                            // A gitfile with an invalid target aborts Git's walk.
                            _ => return Repository::Unknown,
                        }
                    }
                    None => return Repository::Unknown,
                },
                _ => return Repository::Unknown,
            },
            FilesystemEntry::Missing => None,
            _ => return Repository::Unknown,
        };
        if let Some(gitdir) = gitdir {
            match layout(inputs, &gitdir, cwd, environment) {
                Ok(Some(layout)) => return Repository::WorkTree { root: path, layout },
                Ok(None) => (),
                Err(()) => return Repository::Unknown,
            }
        }
        match layout(inputs, &path, cwd, environment) {
            Ok(Some(layout)) => return Repository::Bare(layout),
            Ok(None) => (),
            Err(()) => return Repository::Unknown,
        }
        if path == "/" {
            return Repository::Absent;
        }
        path = path
            .rsplit_once('/')
            .map_or(
                "/",
                |(parent, _)| if parent.is_empty() { "/" } else { parent },
            )
            .to_owned();
    }
    Repository::Unknown
}

fn layout(
    inputs: &mut Inputs<'_>,
    gitdir: &str,
    cwd: &str,
    environment: &ExecutionEnvironment<'_>,
) -> Result<Option<Layout>, ()> {
    let head = crate::path::join_shell_path(gitdir, "HEAD");
    let valid_head = match inputs.entry_with_access(&head, PathTargetAccess::Entry) {
        FilesystemEntry::Symlink { target } => target.starts_with("refs/"),
        FilesystemEntry::File => match inputs.read(&head) {
            Content::Known(text) => head_spelling_is_valid(&text),
            Content::Absent => false,
            Content::Unknown(_) => return Err(()),
        },
        FilesystemEntry::Missing | FilesystemEntry::Directory => false,
        FilesystemEntry::Unavailable { .. } => return Err(()),
    };
    if !valid_head {
        return Ok(None);
    }

    let gitdir = inputs.working_directory(gitdir).ok_or(())?;
    let common = match environment.scalar("GIT_COMMON_DIR").map_err(|_| ())? {
        Some(path) if !path.is_empty() => relative_to(cwd, path),
        Some(_) => return Err(()),
        None => match inputs.read(&crate::path::join_shell_path(&gitdir, "commondir")) {
            Content::Absent => gitdir.clone(),
            Content::Known(path) => {
                let path = path.trim_end_matches(['\r', '\n']);
                if path.is_empty() || path.contains('\0') {
                    return Err(());
                }
                relative_to(&gitdir, path)
            }
            Content::Unknown(_) => return Err(()),
        },
    };
    let common = inputs.working_directory(&common).ok_or(())?;
    let objects = match environment.scalar("GIT_OBJECT_DIRECTORY").map_err(|_| ())? {
        Some("") => return Ok(None),
        Some(path) => relative_to(cwd, path),
        None => crate::path::join_shell_path(&common, "objects"),
    };
    let refs = crate::path::join_shell_path(&common, "refs");
    for path in [&objects, &refs] {
        match inputs.entry(path) {
            FilesystemEntry::Directory => {
                // Resolving the dot entry tests traversal of the directory itself.
                let dot = format!("{path}/.");
                let entry = inputs.view.entry(&dot);
                inputs.evidence.namespace_observations.push(
                    caushell_types::FilesystemObservation {
                        source: inputs.view.source(),
                        path: dot,
                        entry: entry.clone(),
                    },
                );
                match entry {
                    FilesystemEntry::Directory => (),
                    FilesystemEntry::Missing => return Ok(None),
                    _ => return Err(()),
                }
            }
            FilesystemEntry::Missing => return Ok(None),
            _ => return Err(()),
        }
    }
    Ok(Some(Layout { gitdir, common }))
}

fn relative_to(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", base.trim_end_matches('/'))
    }
}

fn head_spelling_is_valid(text: &str) -> bool {
    text.strip_prefix("ref:").is_some_and(|reference| {
        reference
            .trim_start_matches(|ch: char| ch.is_ascii_whitespace())
            .starts_with("refs/")
    }) || text
        .as_bytes()
        .get(..40)
        .is_some_and(|prefix| prefix.iter().all(u8::is_ascii_hexdigit))
}
