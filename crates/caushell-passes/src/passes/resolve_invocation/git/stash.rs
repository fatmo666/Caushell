use caushell_profile::{BoundInvocation, EffectKind, EffectTarget};
use caushell_query::path_is_within_root;
use caushell_types::RepositoryWorktreePathSet;
use std::collections::BTreeSet;

use super::{absolute, decoded_task_arguments};

pub(super) fn explicit_pathspecs(bound: &BoundInvocation) -> Option<Vec<String>> {
    if !matches!(bound.form_id.as_str(), "push_stash" | "push_stash_default")
        || bound.operation_semantics_unresolved
        || !bound.residuals.is_empty()
    {
        return None;
    }
    let paths = decoded_task_arguments(bound, "pathspecs")?;
    // Git expands pathspec magic and globs even when Bash quotes the argument.
    (!paths.is_empty()
        && paths.iter().all(|path| {
            !path.is_empty()
                && !path.starts_with(':')
                && !path.contains(['*', '?', '[', '\\'])
                && !path.split('/').any(|component| component == "..")
        }))
    .then_some(paths)
}

pub(super) fn worktree_writes(cwd: &str, root: &str, paths: &[String]) -> Option<BTreeSet<String>> {
    paths
        .iter()
        .map(|path| {
            let path = absolute(cwd, path);
            let relative = path
                .strip_prefix(root.trim_end_matches('/'))?
                .strip_prefix('/')?;
            let entry = relative
                .split('/')
                .next()
                .filter(|entry| !entry.is_empty())?;
            // Reverse application can remove empty parent directories up to this entry.
            Some(crate::path::join_shell_path(root, entry))
        })
        .collect()
}

pub(super) fn administrative_writes(
    common_dir: &str,
    git_dir: &str,
    index: &str,
    objects: &str,
) -> Vec<String> {
    let mut roots: Vec<&str> = Vec::new();
    let index_lock = format!("{index}.lock");
    for path in [common_dir, git_dir, objects, index, &index_lock] {
        if !roots.iter().any(|root| path_is_within_root(path, root)) {
            roots.retain(|root| !path_is_within_root(root, path));
            roots.push(path);
        }
    }
    roots.into_iter().map(str::to_owned).collect()
}

pub(super) fn bind_paths(
    bound: &mut BoundInvocation,
    worktree_writes: BTreeSet<String>,
    administrative_writes: Vec<String>,
) {
    let metadata = bound.effects.iter().find(|effect| {
        effect.kind == EffectKind::WritePath
            && matches!(&effect.target, EffectTarget::ToolConventionPath(path)
                if path.convention == "git.repository_metadata")
    });
    let Some(metadata) = metadata.cloned() else {
        return;
    };
    bound.effects.retain(|effect| {
        effect.kind != EffectKind::WritePath
            || !(matches!(&effect.target, EffectTarget::ToolConventionPath(target)
                if target.convention == "git.repository_metadata")
                || matches!(
                    &effect.target,
                    EffectTarget::MutationScope(
                        caushell_profile::MutationScopeTarget::RepositoryWorktree {
                            path_set: RepositoryWorktreePathSet::Tracked,
                            ..
                        }
                    )
                ))
    });
    let paths = administrative_writes
        .into_iter()
        .map(|path| (path, "git.repository_metadata"))
        .chain(
            worktree_writes
                .into_iter()
                .map(|path| (path, "git.stash_worktree")),
        );
    bound.effects.extend(paths.map(|(path, convention)| {
        let mut effect = metadata.clone();
        if let EffectTarget::ToolConventionPath(target) = &mut effect.target {
            target.path = path;
            target.convention = convention.into();
        }
        effect
    }));
}
