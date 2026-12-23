//! Resolve bounded file and directory inputs and outputs.
//! Observations do not assert that any output exists or grant write permission.
use super::{Input, namespace_state::Baseline};
use crate::path::namespace::{NamespaceResolver, unresolved};
use caushell_profile::DirectoryFileSelection;
use caushell_runner::{DirectoryReadBudget, FilesystemView};
use caushell_types::*;
use std::{collections::BTreeSet, path::Path, sync::Arc};

pub(super) fn resolve(
    input: &Input,
    resolver: &mut NamespaceResolver,
    view: Arc<dyn FilesystemView>,
    budget: &mut DirectoryReadBudget,
    entry_directory: &str,
    created_root: Option<&str>,
) -> (Baseline, DirectoryTreeEvidence) {
    let roots = match &input.fact.lexical {
        PathResolution::Concrete { path } => vec![input.fact.spelling.as_ref().unwrap_or(path).clone()],
        PathResolution::BoundedPathSet {
            roots,
            may_escape: false,
        } => roots.clone(),
        PathResolution::FileNamePrefix { directory, .. } => vec![directory.clone()],
        _ => Vec::new(),
    };
    let mut evidence = DirectoryTreeEvidence {
        node_id: input.fact.source_node_id.clone(),
        roots: Vec::new(),
        directories: Vec::new(),
        complete: false,
        gap: None,
    };
    // Explicit directory creation contracts can describe prospective roots.
    // Other bounded mutations need a directory observation to anchor absence
    // in the command's execution namespace.
    let namespace_effect = input.declared_namespace_effect.or(input.namespace_effect);
    let can_create_root = matches!(
        namespace_effect,
        Some(PathNamespaceEffect::DirectoryCreate | PathNamespaceEffect::DirectoryTreeWrite)
    );
    let accepts_file = namespace_effect == Some(PathNamespaceEffect::FileOrDirectoryTreeWrite);
    let tree_write =
        accepts_file || namespace_effect == Some(PathNamespaceEffect::DirectoryTreeWrite);
    let mut file_only = accepts_file;
    let mut observations = Vec::new();
    let result = (|| {
        if roots.is_empty() || roots.len() > 64 {
            return Err("directory write family has no bounded root".to_owned());
        }
        let mut queue = Vec::new();
        let mut seen = BTreeSet::new();
        let mut linked_files = BTreeSet::new();
        let mut entries = 0;
        let mut execution_directory_observed = None;
        let mut observed_entry = None;
        for spelling in roots {
            let (resolution, obs) = resolver.resolve(&spelling, PathTargetAccess::Follow);
            observations.extend(obs);
            let SemanticResolution::Resolved {
                value: PathResolution::Concrete { path },
            } = resolution
            else {
                return Err("directory family root namespace is unresolved".into());
            };
            evidence.roots.push(path.clone());
            if accepts_file {
                let (entry, entry_observations) = resolver.resolve(&spelling, PathTargetAccess::Entry);
                observations.extend(entry_observations);
                let SemanticResolution::Resolved { value: PathResolution::Concrete { path: entry } } = entry
                else {
                    return Err("write entry namespace is unresolved".into());
                };
                if entry != path {
                    evidence.roots.push(entry);
                }
            }
            queue.push((path, 0, input.input_patterns.iter().collect::<Vec<_>>()));
        }
        while let Some((path, depth, patterns)) = queue.pop() {
            if !seen.insert(path.clone()) {
                continue;
            }
            let entry = view.entry(&path);
            observations.push(FilesystemObservation {
                source: view.source(),
                path: path.clone(),
                entry: entry.clone(),
            });
            match entry {
                FilesystemEntry::Missing if depth == 0 => {
                    if input.fact.operation.is_mutation() && !can_create_root
                        && created_root != Some(path.as_str())
                    {
                        let anchored = *execution_directory_observed.get_or_insert_with(|| {
                            input.directory_anchor.as_deref().is_some_and(|directory| {
                                observe_directory(
                                    directory,
                                    resolver,
                                    view.as_ref(),
                                    &mut observations,
                                )
                                .is_some()
                            })
                        });
                        // A dispatch may select a directory only if traversal
                        // reaches it. A missing subtree of the observed entry
                        // directory still has a namespace anchor, without
                        // substituting the entry directory for the child cwd.
                        if !anchored
                            && !observed_entry
                                .get_or_insert_with(|| {
                                    observe_directory(
                                        entry_directory,
                                        resolver,
                                        view.as_ref(),
                                        &mut observations,
                                    )
                                })
                                .as_ref()
                                .is_some_and(|entry| {
                                    caushell_query::path_is_within_root(&path, entry)
                                })
                        {
                            let observed_parent = Path::new(&path).parent().is_some_and(|parent| {
                                observations.iter().any(|observation| {
                                    observation.entry == FilesystemEntry::Directory
                                        && Path::new(&observation.path) == parent
                                })
                            });
                            if !accepts_file
                                || evidence.roots.as_slice() != std::slice::from_ref(&path)
                                || !observed_parent
                            {
                                return Err(
                                    "missing bounded target root lacks an observed execution directory"
                                        .into(),
                                );
                            }
                            // Another command can create this entry before use.
                            // Retain the subtree bound for overlap checks.
                            file_only = false;
                        }
                    }
                    continue;
                }
                FilesystemEntry::Missing => {
                    return Err("directory write family changed during traversal".into());
                }
                FilesystemEntry::File if depth == 0
                    && (accepts_file || input.fact.operation == PathTargetOperation::LoadCode) => continue,
                FilesystemEntry::Directory => file_only = false,
                _ => {
                    return Err(
                        "directory write family contains a non-directory root or unresolved link"
                            .into(),
                    );
                }
            }
            let read = budget.read(view.as_ref(), &path, depth);
            evidence.directories.push(read.observation.clone());
            let Some(children) = read.complete_entries(&path, DirectoryReadLimits::default())
            else {
                return Err(
                    "directory write family is incomplete or over its traversal budget".into(),
                );
            };
            for child in children {
                // A directory matched by the final component includes its contents.
                let matching = patterns.iter().copied().filter(|pattern| {
                    pattern.components.get(depth)
                        .is_none_or(|part| part.matches(&child.name, true, true))
                });
                if !patterns.is_empty() && matching.clone().next().is_none() {
                    continue;
                }
                if child.kind == DirectoryEntryKind::Directory {
                    if matches!(input.directory_file_selection,
                        Some(DirectoryFileSelection::Generated { recursive: false, .. }))
                    {
                        continue;
                    }
                } else {
                    match &input.directory_file_selection {
                        Some(DirectoryFileSelection::Enumerated {
                            suffix,
                            include_hidden,
                        }) if !child.name.ends_with(suffix)
                            || (!include_hidden && child.name.starts_with('.')) =>
                        {
                            continue;
                        }
                        Some(DirectoryFileSelection::Generated { extension, recursive })
                            if different_extension(&child.name, extension) =>
                        {
                            if !recursive || child.kind != DirectoryEntryKind::Symlink {
                                continue;
                            }
                            let child_path =
                                format!("{}/{name}", path.trim_end_matches('/'), name = child.name);
                            let (target, chain) =
                                resolver.resolve(&child_path, PathTargetAccess::Follow);
                            if let SemanticResolution::Resolved { value } = target
                                && let Some(target) = value.concrete_path()
                                && chain.iter().any(|entry| {
                                    entry.path == target && entry.entry == FilesystemEntry::File
                                })
                            {
                                observations.extend(chain);
                                continue;
                            }
                            return Err("generated output subtree is unresolved".into());
                        }
                        _ => {}
                    }
                }
                entries += 1;
                if entries > MAX_DIRECTORY_ENTRIES {
                    return Err("directory write family entry budget exceeded".into());
                }
                let child_path =
                    format!("{}/{name}", path.trim_end_matches('/'), name = child.name);
                if tree_write && child.kind == DirectoryEntryKind::Symlink {
                    let (resolved, chain) = resolver.resolve(&child_path, PathTargetAccess::Follow);
                    observations.extend(chain);
                    let SemanticResolution::Resolved {
                        value: PathResolution::Concrete { path: target },
                    } = resolved
                    else {
                        return Err("directory write link target is unresolved".into());
                    };
                    if !view.is_regular_file(&target) {
                        return Err(
                            "directory write link target is not a known regular file".into()
                        );
                    }
                    // Retain the entry's tree and any additional file reached through it.
                    if !evidence
                        .roots
                        .iter()
                        .any(|root| caushell_query::path_is_within_root(&target, root))
                    {
                        linked_files.insert(target);
                    }
                    continue;
                }
                let actual = view.entry(&child_path);
                let expected = match child.kind {
                    DirectoryEntryKind::Directory => FilesystemEntry::Directory,
                    DirectoryEntryKind::File => FilesystemEntry::File,
                    _ => {
                        return Err(
                            "directory write family contains links or special entries".into()
                        );
                    }
                };
                if actual != expected {
                    return Err("directory write family changed during traversal".into());
                }
                observations.push(FilesystemObservation {
                    source: view.source(),
                    path: child_path.clone(),
                    entry: actual,
                });
                if child.kind == DirectoryEntryKind::Directory {
                    queue.push((child_path, depth + 1, matching.collect()));
                }
            }
        }
        evidence.roots.extend(linked_files);
        // Recheck the complete snapshots, including directories which appeared
        // empty. A mixed snapshot cannot be used as a closed namespace proof.
        for o in &evidence.directories {
            if view.read_directory(&o.path, o.limits).observation != *o {
                return Err("directory write family changed after traversal".into());
            }
        }
        for o in &observations {
            if view.entry(&o.path) != o.entry {
                return Err("directory family ancestor changed during observation".into());
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            evidence.complete = true;
            let value = match (&input.fact.lexical, evidence.roots.as_slice()) {
                (PathResolution::Concrete { .. }, [path]) if file_only => {
                    PathResolution::Concrete { path: path.clone() }
                }
                (PathResolution::FileNamePrefix { prefix, .. }, [directory]) => {
                    PathResolution::FileNamePrefix {
                        directory: directory.clone(),
                        prefix: prefix.clone(),
                    }
                }
                _ => PathResolution::BoundedPathSet {
                    roots: evidence.roots.clone(),
                    may_escape: false,
                },
            };
            (
                (
                    SemanticResolution::Resolved { value },
                    observations,
                ),
                evidence,
            )
        }
        Err(gap) => {
            evidence.gap = Some(gap.clone());
            (
                (
                    unresolved(SemanticGapKind::UnknownTarget, gap),
                    observations,
                ),
                evidence,
            )
        }
    }
}

fn different_extension(name: &str, expected: &str) -> bool {
    match name.rsplit_once('.') {
        Some((_, extension)) => extension.is_ascii() && !extension.eq_ignore_ascii_case(expected),
        None => name.is_ascii(),
    }
}

fn observe_directory(
    spelling: &str,
    resolver: &mut NamespaceResolver,
    view: &dyn FilesystemView,
    observations: &mut Vec<FilesystemObservation>,
) -> Option<String> {
    let (resolved, anchor_observations) = resolver.resolve(spelling, PathTargetAccess::Follow);
    observations.extend(anchor_observations);
    let SemanticResolution::Resolved {
        value: PathResolution::Concrete { path },
    } = resolved
    else {
        return None;
    };
    let entry = view.entry(&path);
    let directory = entry == FilesystemEntry::Directory;
    observations.push(FilesystemObservation {
        source: view.source(),
        path: path.clone(),
        entry,
    });
    directory.then_some(path)
}
