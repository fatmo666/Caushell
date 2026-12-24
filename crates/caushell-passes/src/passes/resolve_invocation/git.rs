//! One native configuration source resolution, consumed by dispatch and paths.
mod repository;
mod stash;
use super::*;
use caushell_profile::{
    BoundInvocation, ConfiguredExecutionSource, ConfiguredExecutionValue, GitConfigEvent, GitConfigValue,
    GitConfiguration, git_boolean, parse_git_config_parameters, parse_git_configuration,
};
use caushell_runner::{FileContentRead, FilesystemView, MAX_FILE_CONTENT_BYTES};
use caushell_types::{
    FileContentSource, FileContentStatus, PathResolution, PathTargetAccess, SemanticResolution,
    ToolConfigParseEvidence,
};
use std::{collections::BTreeSet, sync::Arc};

#[derive(Clone)]
enum Content {
    Absent,
    Known(String),
    Unknown(String),
}
struct Inputs<'a> {
    view: Arc<dyn FilesystemView>,
    visible: Box<dyn FnMut(&str) -> crate::support::StaticFileContent + 'a>,
    paths: Vec<PathResolution>,
    evidence: ToolConfigParseEvidence,
    stack: Vec<String>,
    remaining_files: usize,
    remaining_bytes: usize,
    home: Option<String>,
    convention: String,
    source_conventions: BTreeMap<String, String>,
    configuration_locations: Option<Vec<(String, PathResolution)>>,
}
impl Inputs<'_> {
    fn hook_access_at_entry(
        &mut self,
        path: &str,
    ) -> Option<(String, caushell_runner::FileExecutionAccess)> {
        let (resolution, observations) =
            crate::path::namespace::NamespaceResolver::new(self.view.clone())
                .resolve(path, PathTargetAccess::Follow);
        let SemanticResolution::Resolved { value } = resolution else {
            return None;
        };
        let concrete = value.concrete_path()?;
        if [path, concrete].iter().any(|path| {
            !matches!((self.visible)(path), crate::support::StaticFileContent::Unobserved)
        }) {
            return None;
        }
        let mode = self.view.file_execution_access(concrete)?;
        self.evidence.namespace_observations.extend(observations);
        Some((concrete.to_owned(), mode))
    }

    fn working_directory(&mut self, path: &str) -> Option<String> {
        let (resolution, observations) =
            crate::path::namespace::NamespaceResolver::new(self.view.clone())
                .resolve(path, PathTargetAccess::Follow);
        // Repository discovery walks physical parents. A link overwritten by
        // the same action does not establish the physical starting directory.
        let changing_link = observations.iter().any(|item| {
            matches!(item.entry, caushell_types::FilesystemEntry::Symlink { .. })
                && !matches!(
                    (self.visible)(&item.path),
                    crate::support::StaticFileContent::Unobserved
                )
        });
        self.evidence.namespace_observations.extend(observations);
        match resolution {
            SemanticResolution::Resolved { value } if !changing_link => {
                value.concrete_path().map(str::to_owned)
            }
            _ => None,
        }
    }

    fn entry(&mut self, path: &str) -> caushell_types::FilesystemEntry {
        self.entry_with_access(path, PathTargetAccess::Follow)
    }

    fn entry_with_access(
        &mut self,
        path: &str,
        access: PathTargetAccess,
    ) -> caushell_types::FilesystemEntry {
        match (self.visible)(path) {
            crate::support::StaticFileContent::Known(_) => {
                return caushell_types::FilesystemEntry::File;
            }
            crate::support::StaticFileContent::Unknown => {
                return caushell_types::FilesystemEntry::Unavailable {
                    reason: "Git discovery namespace is changed or unknown".into(),
                };
            }
            crate::support::StaticFileContent::Unobserved => (),
        }
        let (resolution, observations) =
            crate::path::namespace::NamespaceResolver::new(self.view.clone())
                .resolve(path, access);
        self.evidence
            .namespace_observations
            .extend(observations.clone());
        let SemanticResolution::Resolved { value } = resolution else {
            return caushell_types::FilesystemEntry::Unavailable {
                reason: "Git discovery path is unresolved".into(),
            };
        };
        let Some(path) = value.concrete_path() else {
            return caushell_types::FilesystemEntry::Unavailable {
                reason: "Git discovery path is not unique".into(),
            };
        };
        if observations
            .iter()
            .any(|o| matches!(o.entry, caushell_types::FilesystemEntry::Missing))
        {
            caushell_types::FilesystemEntry::Missing
        } else {
            let entry = self.view.entry(path);
            if access == PathTargetAccess::Entry {
                self.evidence.namespace_observations.push(caushell_types::FilesystemObservation {
                    source: self.view.source(),
                    path: path.into(),
                    entry: entry.clone(),
                });
            }
            entry
        }
    }
    fn overlay(
        &mut self,
        state: &mut GitConfiguration,
        key: &str,
        value: Option<String>,
        source: &str,
    ) {
        let key_lower = key.to_ascii_lowercase();
        if key_lower == "include.path" {
            self.convention = "git.command_config".into();
            match value {
                Some(path) if path.starts_with('/') => self.file(state, &path, 0),
                Some(path) if path.starts_with("~/") && self.home.is_some() => {
                    let path =
                        crate::path::join_shell_path(self.home.as_deref().unwrap(), &path[2..]);
                    self.file(state, &path, 0);
                }
                _ => state.unresolved("Git command/environment include path unresolved"),
            }
        } else if key_lower.starts_with("includeif.") && key_lower.ends_with(".path") {
            state.unresolved("conditional Git command/environment include unresolved");
        } else {
            state.set(key, value, source);
        }
    }
    fn read(&mut self, path: &str) -> Content {
        if self.remaining_files == 0 {
            return Content::Unknown("Git input file budget exhausted".into());
        }
        self.remaining_files -= 1;
        let mut namespace = crate::path::namespace::NamespaceResolver::new(self.view.clone());
        let visible = (self.visible)(path);
        let read = match visible {
            crate::support::StaticFileContent::Known(text) => FileContentRead::complete(
                FileContentSource::Graph,
                path,
                MAX_FILE_CONTENT_BYTES,
                None,
                text.into_bytes(),
            ),
            crate::support::StaticFileContent::Unknown => FileContentRead::failed(
                FileContentSource::Graph,
                path,
                MAX_FILE_CONTENT_BYTES,
                FileContentStatus::Changed,
                "source-visible native input changed or is unknown",
            ),
            crate::support::StaticFileContent::Unobserved => {
                let (resolution, before) = namespace.resolve(path, PathTargetAccess::Follow);
                self.evidence.namespace_observations.extend(before.clone());
                let SemanticResolution::Resolved { value } = resolution else {
                    return Content::Unknown("Git input namespace unresolved".into());
                };
                let Some(concrete) = value.concrete_path() else {
                    return Content::Unknown("Git input namespace is not unique".into());
                };
                if before
                    .iter()
                    .any(|o| matches!(o.entry, caushell_types::FilesystemEntry::Missing))
                {
                    self.paths
                        .push(PathResolution::Concrete { path: path.into() });
                    self.evidence.files.push(
                        FileContentRead::failed(
                            FileContentSource::SuppliedView,
                            concrete,
                            MAX_FILE_CONTENT_BYTES,
                            FileContentStatus::Missing,
                            "observed absence",
                        )
                        .observation,
                    );
                    return Content::Absent;
                }
                let result = self.view.read_file(concrete, MAX_FILE_CONTENT_BYTES);
                let (after, observations) =
                    crate::path::namespace::NamespaceResolver::new(self.view.clone())
                        .resolve(path, PathTargetAccess::Follow);
                if after
                    != (SemanticResolution::Resolved {
                        value: value.clone(),
                    })
                    || before != observations
                {
                    return Content::Unknown("Git input namespace changed during read".into());
                }
                if result.observation.status == FileContentStatus::Missing {
                    return Content::Unknown(
                        "Git namespace and content observations disagree".into(),
                    );
                }
                if concrete != path {
                    self.paths.push(PathResolution::Concrete {
                        path: concrete.into(),
                    });
                    let bytes = result
                        .complete_bytes(concrete, MAX_FILE_CONTENT_BYTES)
                        .map(|v| v.to_vec());
                    self.evidence.files.push(result.observation.clone());
                    if let Some(bytes) = bytes {
                        return self.bytes(bytes);
                    }
                    return Content::Unknown("Git input content unavailable".into());
                }
                result
            }
        };
        self.paths
            .push(PathResolution::Concrete { path: path.into() });
        let bytes = read
            .complete_bytes(path, MAX_FILE_CONTENT_BYTES)
            .map(|v| v.to_vec());
        self.evidence.files.push(read.observation.clone());
        match bytes {
            Some(bytes) => self.bytes(bytes),
            None => Content::Unknown(format!("Git input {}: {:?}", path, read.observation.status)),
        }
    }
    fn bytes(&mut self, bytes: Vec<u8>) -> Content {
        if bytes.len() > self.remaining_bytes {
            return Content::Unknown("Git input byte budget exhausted".into());
        }
        self.remaining_bytes -= bytes.len();
        String::from_utf8(bytes)
            .map(Content::Known)
            .unwrap_or_else(|_| Content::Unknown("Git input is not UTF-8".into()))
    }
    fn record_configuration_location(&mut self, path: PathResolution) {
        if let Some(locations) = &mut self.configuration_locations
            && locations.len() < 128
        {
            locations.push((self.convention.clone(), path));
        }
    }

    fn file(&mut self, state: &mut GitConfiguration, path: &str, depth: usize) {
        if depth > 8 || self.stack.iter().any(|p| p == path) {
            state.unresolved("Git include depth/cycle unresolved");
            return;
        }
        self.record_configuration_location(PathResolution::Concrete { path: path.into() });
        match self.read(path) {
            Content::Absent => (),
            Content::Unknown(reason) => {
                self.evidence.errors.push(reason.clone());
                state.unresolved(reason);
            }
            Content::Known(text) => match parse_git_configuration(&text) {
                Err(reason) => {
                    self.evidence.errors.push(reason.clone());
                    state.unresolved(reason);
                }
                Ok(events) => {
                    self.source_conventions
                        .insert(path.into(), self.convention.clone());
                    self.stack.push(path.into());
                    for event in events {
                        match event {
                            GitConfigEvent::Value { key, value } => state.set(&key, value, path),
                            GitConfigEvent::Include {
                                path: include,
                                conditional,
                            } => {
                                if conditional {
                                    state.unresolved(
                                        "conditional Git include cannot be proved active/inactive",
                                    );
                                    continue;
                                }
                                let include = if let Some(tail) = include.strip_prefix("~/") {
                                    let Some(home) = &self.home else {
                                        state.unresolved("Git include home is unknown");
                                        continue;
                                    };
                                    crate::path::join_shell_path(home, tail)
                                } else if include.starts_with('~') {
                                    state.unresolved("Git named-user include home unresolved");
                                    continue;
                                } else if include.starts_with('/') {
                                    crate::path::normalize_shell_path(&include)
                                } else {
                                    crate::path::join_shell_path(
                                        path.rsplit_once('/').map_or(".", |(p, _)| p),
                                        &include,
                                    )
                                };
                                self.file(state, &include, depth + 1);
                            }
                        }
                    }
                    self.stack.pop();
                }
            },
        }
    }
}

fn cli_pairs(
    bound: &caushell_profile::BoundInvocation,
    environment: &crate::support::ExecutionEnvironment<'_>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut items = Vec::new();
    for parameter in &bound.bound_parameters {
        let is_env = parameter.name.as_str() == "configuration_environment";
        if !is_env && parameter.name.as_str() != "configuration_overrides" {
            continue;
        }
        for value in &parameter.values {
            let caushell_profile::BoundValue::Argument { span, .. } = value else {
                return Err("Git command config argv unresolved".into());
            };
            let Some(caushell_profile::SemanticValueResolution::Known(text)) =
                caushell_profile::project_value(
                    &caushell_profile::ValueProjection::Identity,
                    value,
                )
            else {
                return Err("Git command config scalar unresolved".into());
            };
            let (key, value) = text
                .split_once('=')
                .map_or((text.as_str(), None), |(k, v)| (k, Some(v.to_owned())));
            let value = if is_env {
                Some(
                    environment
                        .scalar(
                            value
                                .as_deref()
                                .ok_or("Git config-env lacks environment name")?,
                        )?
                        .ok_or("Git config-env variable absent")?
                        .to_owned(),
                )
            } else {
                value
            };
            items.push((span.start_byte, key.to_owned(), value));
        }
    }
    items.sort_by_key(|x| x.0);
    if items.windows(2).any(|v| v[0].0 == v[1].0) {
        return Err("Git configuration argv order is not unique".into());
    }
    Ok(items.into_iter().map(|(_, k, v)| (k, v)).collect())
}
fn environment_pairs(
    state: &mut GitConfiguration,
    environment: &crate::support::ExecutionEnvironment<'_>,
    inputs: &mut Inputs<'_>,
) {
    match environment.scalar("GIT_CONFIG_COUNT") {
        Ok(None) => (),
        Ok(Some(n)) => match n.parse::<usize>() {
            Ok(n) if n <= 256 => {
                for i in 0..n {
                    match (
                        environment.scalar(&format!("GIT_CONFIG_KEY_{i}")),
                        environment.scalar(&format!("GIT_CONFIG_VALUE_{i}")),
                    ) {
                        (Ok(Some(key)), Ok(Some(value))) => inputs.overlay(
                            state,
                            key,
                            Some(value.into()),
                            "<Git environment key/value>",
                        ),
                        _ => state.unresolved("Git environment config pair unresolved"),
                    }
                }
            }
            _ => state.unresolved("Git environment config count invalid or over budget"),
        },
        Err(reason) => state.unresolved(reason),
    }
    match environment.scalar("GIT_CONFIG_PARAMETERS") {
        Ok(None) => (),
        Ok(Some(text)) => match parse_git_config_parameters(text) {
            Ok(pairs) => {
                for (k, v) in pairs {
                    inputs.overlay(state, &k, v, "<GIT_CONFIG_PARAMETERS>")
                }
            }
            Err(reason) => state.unresolved(reason),
        },
        Err(reason) => state.unresolved(reason),
    }
}
fn absolute(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        crate::path::normalize_shell_path(path)
    } else {
        crate::path::join_shell_path(base, path)
    }
}

// git_config_pathname/interpolate_path run before run-command's shell test.
// Unsupported installation/account interpolation stays unknown, never a
// guessed literal path whose observed absence would suppress execution.
fn native_pathname(path: &str, home: Option<&str>) -> Option<String> {
    if let Some(tail) = path.strip_prefix("~/") {
        home.filter(|h| !h.is_empty())
            .map(|h| format!("{h}/{tail}"))
    } else if path.starts_with('~') || path.starts_with("%(prefix)/") {
        None
    } else {
        Some(path.into())
    }
}

fn historical_nonexecutable(
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    path: &str,
) -> bool {
    let history = caushell_query::ExecutionUnitHistoryQuery::new()
        .before_sequence(request.sequence_no)
        .execute(caushell_query::QuerySession::from_session(&session));
    let mut disabled = false;
    for unit in history
        .execution_units()
        .iter()
        .rev()
        .take(256)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let Ok(parsed) = caushell_parse::parse_command(unit.raw_text(), unit.shell_kind()) else {
            disabled = false;
            continue;
        };
        let cwd = caushell_runner::EffectiveCwd::known(
            unit.top_level()
                .map(|u| u.cwd_before())
                .unwrap_or(request.shell_state_before.cwd()),
        );
        let obs = source_scope_observations(
            registry,
            request,
            &parsed,
            parsed.commands.len().saturating_sub(1),
            &SessionBindings::new(),
        );
        let cwds = super::super::compute_effective_cwd::source_scope_execution_cwds(
            &parsed, request, &cwd, &obs,
        )
        .1;
        disabled = crate::support::git_hooks::hook_explicitly_nonexecutable(
            path,
            &parsed,
            parsed.commands.len(),
            &obs,
            &cwds,
            request.home.as_deref(),
            disabled,
            None,
        );
    }
    disabled
}

#[derive(PartialEq, Eq)]
enum IndexUse {
    Never,
    May,
    MayInRepository,
    Index,
}

fn native_path_inside(
    path: &str,
    root: &str,
    cwd: Option<&str>,
    inputs: &mut Inputs<'_>,
) -> Option<bool> {
    let mut ns = crate::path::namespace::NamespaceResolver::new(inputs.view.clone());
    let (base, observations) = ns.resolve(root, PathTargetAccess::Follow);
    inputs.evidence.namespace_observations.extend(observations);
    let SemanticResolution::Resolved { value: base } = base else {
        return None;
    };
    let root = base.concrete_path()?;
    if !path.starts_with('/') {
        let cwd = std::path::Path::new(cwd?);
        let prefix = cwd.strip_prefix(root).ok()?;
        let relative = prefix.join(path);
        let relative = crate::path::normalize_shell_path(relative.to_str()?);
        return Some(relative != ".." && !relative.starts_with("../"));
    }
    let path = crate::path::normalize_shell_path(path);
    // Git considers a lexical worktree prefix inside before resolving symlinks
    // beneath it. Outside aliases are resolved only up to the first prefix that
    // reaches the worktree. Full realpath containment is a different question.
    if path == root || path.starts_with(&format!("{}/", root.trim_end_matches('/'))) {
        return Some(true);
    }
    let mut prefix = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        prefix.push('/');
        prefix.push_str(part);
        if !matches!(
            (inputs.visible)(&prefix),
            crate::support::StaticFileContent::Unobserved
        ) {
            return None;
        }
        let (resolution, observations) = ns.resolve(&prefix, PathTargetAccess::Follow);
        let missing = observations
            .iter()
            .any(|o| matches!(o.entry, caushell_types::FilesystemEntry::Missing));
        inputs.evidence.namespace_observations.extend(observations);
        let SemanticResolution::Resolved { value } = resolution else {
            return None;
        };
        if value.concrete_path() == Some(root) {
            return Some(true);
        }
        // Missing prefixes either select no-index or fail before reading an
        // index. They cannot later cross a verified-missing prefix into a repo.
        if missing {
            return Some(false);
        }
    }
    Some(false)
}

fn diff_index_use(
    registry: &ProfileRegistry,
    resolved: &caushell_profile::ResolvedInvocationArtifact,
    root: Option<&str>,
    cwd: Option<&str>,
    inputs: &mut Inputs<'_>,
) -> IndexUse {
    let bound = &resolved.bound;
    if bound.subcommand_path != ["diff"] {
        return IndexUse::Index;
    }
    let Some(profile) = registry.lookup(&resolved.normalized_command_name).profile else {
        return IndexUse::May;
    };
    let Ok(selection) =
        caushell_profile::select_invocation(profile, &resolved.materialized_projection.invocation)
    else {
        return IndexUse::May;
    };
    let scope = selection.form_scope;
    let Some(args) = resolved
        .materialized_projection
        .invocation
        .args
        .get(scope.start_index..scope.end_index)
    else {
        return IndexUse::May;
    };
    let words: Vec<_> = args.iter().map(caushell_profile::argument_structure).collect();
    let Some(raw) = words.iter().map(|word| word.exact_value()).collect::<Option<Vec<_>>>() else {
        // Variable field counts cannot select no-index when every possible
        // operand stays in the worktree and no option requests it.
        let Some(root) = root else { return IndexUse::May };
        if words.iter().map(|word| word.exact_value())
            .take_while(|word| *word != Some("--"))
            .any(|word| word == Some("--no-index"))
        {
            return IndexUse::May;
        }
        let local = args.iter().zip(&words).all(|(arg, word)| match word.exact_value() {
            Some(value) => native_path_inside(value, root, cwd, inputs) == Some(true),
            None => matches!(arg.runtime_argument_domain,
                Some(caushell_types::RuntimeArgumentDomain::LocalFilenameOrEmpty))
                && native_path_inside(".", root, cwd, inputs) == Some(true),
        });
        return if !local {
            IndexUse::May
        } else if selection.form.id.as_str() == "inspect_diff" {
            IndexUse::MayInRepository
        } else {
            IndexUse::Index
        };
    };
    // Reproduce cmd_diff's pre-scan on native argv, not the operand projection:
    // that scan deliberately stops at the first non-option and does not skip
    // another option's operand. --no-index after -- is data.
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == "--" {
            i += 1;
            break;
        }
        if raw[i] == "--no-index" {
            return IndexUse::Never;
        }
        if !raw[i].starts_with('-') {
            break;
        }
        i += 1;
    }
    let index_is_conditional = decoded_task_arguments(bound, "revision_args").map_or_else(
        || decoded_task_arguments(bound, "pathspecs").is_none_or(|args| args.len() == 2),
        |args| args.len() >= 2,
    );
    let Some(root) = root else {
        return if index_is_conditional {
            IndexUse::May
        } else {
            IndexUse::Index
        };
    };
    if raw.len() == i + 2 {
        let left = native_path_inside(raw[i], root, cwd, inputs);
        let right = native_path_inside(raw[i + 1], root, cwd, inputs);
        match (left, right) {
            (Some(false), _) | (_, Some(false)) => return IndexUse::Never,
            (Some(true), Some(true)) => (),
            _ => return IndexUse::May,
        }
    }
    // Repository mode rules out a no-index file comparison. The operands can
    // still describe a revision-to-revision comparison that skips the index.
    if index_is_conditional && selection.form.id.as_str() == "inspect_diff" {
        IndexUse::MayInRepository
    } else {
        IndexUse::Index
    }
}

fn diff_file_operands(bound: &BoundInvocation) -> Option<caushell_profile::BoundParameter> {
    let mut slots = bound.bound_parameters.iter().filter(|p| {
        matches!(p.name.as_str(), "revision_args" | "pathspecs") && !p.values.is_empty()
    });
    let mut paths = slots.next()?.clone();
    for slot in slots {
        paths.values.extend_from_slice(&slot.values);
    }
    // A no-index comparison needs two paths. An unexpanded word may still supply both.
    if let [value] = paths.values.as_slice()
        && matches!(
            caushell_profile::project_value(&caushell_profile::ValueProjection::Identity, value),
            Some(caushell_profile::SemanticValueResolution::Known(_))
        )
    {
        return None;
    }
    paths.structured_source = Some(paths.name.clone());
    Some(paths)
}

fn is_stdin_operand(value: &caushell_profile::BoundValue) -> bool {
    matches!(
        caushell_profile::project_value(&caushell_profile::ValueProjection::Identity, value),
        Some(caushell_profile::SemanticValueResolution::Known(path)) if path == "-"
    )
}

fn diff_may_render_patch(selection: &caushell_profile::InvocationSelection) -> bool {
    let mut flags = selection
        .modifiers
        .iter()
        .filter_map(|modifier| modifier.option_flag_occurrences.as_ref())
        .flatten();
    if let Some((_, flag)) = flags.clone()
        .filter(|(_, flag)| matches!(flag.as_str(), "-p" | "-u" | "--patch" | "-s" | "--no-patch"))
        .max_by_key(|(index, _)| index)
    {
        return matches!(flag.as_str(), "-p" | "-u" | "--patch");
    }
    !flags.any(|(_, flag)| {
        matches!(
            flag.as_str(),
            "--stat" | "--numstat" | "--shortstat" | "--raw" | "--summary"
                | "--name-only" | "--name-status" | "--check"
        )
    })
}

fn last_owned_control<'a>(
    selection: &'a caushell_profile::InvocationSelection,
    id: &str,
) -> Option<&'a str> {
    selection
        .modifiers
        .iter()
        .find(|m| m.id.as_str() == id)?
        .option_flag_occurrences
        .as_ref()?
        .last()
        .map(|(_, flag)| flag.as_str())
}

// Git expands pathspec magic and globs even when Bash quotes the argument.
fn literal_pathspec(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with(':')
        && !path.contains(['*', '?', '[', '\\'])
        && !path.split('/').any(|component| component == "..")
}

fn bind_checkout(
    bound: &mut BoundInvocation,
    inputs: &mut Inputs<'_>,
    cwd: &str,
    worktree: Option<&str>,
    gitdir: Option<&str>,
    common: Option<&str>,
) {
    if bound.form_id.as_str() == "checkout_branch_worktree" {
        let revision = decoded_task_arguments(bound, "revision");
        // Git prefers a local branch over a same-named path without `--`.
        let revision_only = matches!(revision.as_deref(), Some([word])
            if literal_pathspec(word) && !word.starts_with(['/', '.']) && !word.ends_with('/')
                && (matches!(
                    inputs.entry_with_access(&absolute(cwd, word), PathTargetAccess::Entry),
                    caushell_types::FilesystemEntry::Missing
                ) || common.is_some_and(|dir| repository::has_local_branch(inputs, dir, word))));
        if !revision_only {
            let mut restore = caushell_profile::Effect::new(EffectKind::RepositoryOperation);
            restore.repository_operation =
                Some(caushell_types::RepositoryOperationKind::TrackedWorktreeDiscard);
            bound.effects.push(restore);
        }
    } else if bound.form_id.as_str() != "checkout_new_branch" {
        return;
    }
    bind_worktree_scope(bound, cwd, worktree);
    if let Some(dir) = gitdir {
        bind_convention_path(bound, "git.repository_metadata", dir);
    }
}

fn bind_worktree_scope(bound: &mut BoundInvocation, cwd: &str, worktree: Option<&str>) {
    for effect in &mut bound.effects {
        if !matches!(
            effect.target,
            EffectTarget::MutationScope(caushell_profile::MutationScopeTarget::RepositoryWorktree { .. })
        ) {
            continue;
        }
        effect.excluded_path_component = Some(".git");
        if let Some(root) = worktree.filter(|root| *root != cwd) {
            effect.target = EffectTarget::ToolConventionPath(
                caushell_profile::ToolConventionPathTarget {
                    path: root.to_owned(),
                    convention: "git.worktree".into(),
                    purpose: Some(PathPurpose::GenericOperand),
                },
            );
        }
    }
}

fn declares_index(bound: &BoundInvocation) -> bool {
    bound.effects.iter().any(
        |effect| matches!(&effect.target, EffectTarget::ToolConventionPath(path) if path.convention == "git.index"),
    )
}

fn searches_history_diffs(bound: &BoundInvocation) -> bool {
    bound.subcommand_path == ["blame"]
        || bound.applied_modifiers.iter().any(|modifier| {
            matches!(modifier.as_str(), "history_pickaxe" | "history_patch" | "history_line_range")
        })
}

fn hashes_files_through_conversion(bound: &BoundInvocation) -> bool {
    bound.subcommand_path == ["hash-object"]
        && bound.form_id.as_str() == "hash_files"
        && !bound.applied_modifiers.iter().any(|id| id.as_str() == "no_filters")
}

fn writes_patch_worktree(effect: &caushell_profile::Effect) -> bool {
    matches!(
        effect.target,
        EffectTarget::MutationScope(caushell_profile::MutationScopeTarget::RepositoryWorktree {
            path_set: caushell_types::RepositoryWorktreePathSet::PatchSelectedTracked, ..
        })
    ) && effect.kind == EffectKind::WritePath
}

fn uses_protected_patch_paths(bound: &BoundInvocation) -> bool {
    bound.subcommand_path == ["apply"]
        && !declares_index(bound)
        && !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && !bound.owned_option_flags.iter().any(|flag| {
            matches!(flag, ArgumentBindingSource::FollowingFlag { flag_name, .. }
                if matches!(flag_name.as_str(), "--unsafe-paths" | "-N" | "--intent-to-add"))
        })
        && bound.effects.iter().any(writes_patch_worktree)
}

fn apply_prior_git_effects(
    observations: &mut [(ResolveInvocationArtifactResult, SessionBindings)],
    before: usize,
    records: &[ExecutionUnitResolveRecord],
    in_scope: impl Fn(&ExecutionUnitResolveRecord) -> bool,
) {
    for (index, (result, bindings)) in observations.iter_mut().take(before).enumerate() {
        let ResolveInvocationArtifactResult::Resolved(raw) = result else {
            continue;
        };
        let protected_patch = uses_protected_patch_paths(&raw.bound);
        if !protected_patch
            && !declares_index(&raw.bound)
            && !searches_history_diffs(&raw.bound)
            && !hashes_files_through_conversion(&raw.bound)
            && !declares_fetch_writes(&raw.bound)
            && crate::support::git_hooks::hook_kind(&raw.bound).is_none()
        {
            continue;
        }
        let canonical = records.iter().find(|record| {
            record.command_ref.command_index == index && in_scope(record)
        });
        if let Some(record) = canonical
            && matches!(&record.result, ResolveInvocationArtifactResult::Resolved(resolved)
                if resolved.bound.native_configuration_resolved)
        {
            *result = record.result.clone();
            *bindings = record.bindings.clone();
        } else if !protected_patch {
            // Raw argument binding cannot rule out a configured executable.
            raw.bound.operation_semantics_unresolved = true;
        }
    }
}

fn declares_fetch_writes(bound: &BoundInvocation) -> bool {
    bound.effects.iter().any(|effect| {
        matches!(&effect.target, EffectTarget::ToolConventionPath(target)
            if target.convention == "git.fetch_objects")
    })
}

fn bind_convention_path(bound: &mut BoundInvocation, convention: &str, path: &str) {
    for effect in &mut bound.effects {
        if let EffectTarget::ToolConventionPath(target) = &mut effect.target
            && target.convention == convention
        {
            path.clone_into(&mut target.path);
        }
    }
}

fn bind_fetch_paths(
    bound: &mut BoundInvocation,
    gitdir: Option<&str>,
    common_dir: Option<&str>,
    objects: Option<&str>,
    no_repository: bool,
) {
    let has = |id| bound.applied_modifiers.iter().any(|modifier| modifier.as_str() == id);
    let changes_shallow = has("shallow_depth") || has("shallow_update");
    let sets_upstream = has("set_upstream");
    let writes = !no_repository && !has("negotiate_only");
    if let Some(common) = common_dir {
        bind_convention_path(bound, "git.local_config", &crate::path::join_shell_path(common, "config"));
    }
    let mut missing_target = false;
    bound.effects.retain_mut(|effect| {
        let EffectTarget::ToolConventionPath(target) = &mut effect.target else {
            return true;
        };
        let path = match target.convention.as_str() {
            "git.fetch_head" if writes => {
                effect.path_access = Some(caushell_profile::PathAccessKind::ContentOpen);
                gitdir.map(|dir| crate::path::join_shell_path(dir, &target.path))
            }
            "git.fetch_objects" if writes => objects.map(str::to_owned),
            "git.fetch_shallow" if writes && changes_shallow => {
                common_dir.map(|dir| crate::path::join_shell_path(dir, &target.path))
            }
            "git.fetch_config" if writes && sets_upstream => {
                common_dir.map(|dir| crate::path::join_shell_path(dir, &target.path))
            }
            "git.fetch_refs" | "git.fetch_reflogs" | "git.fetch_packed_refs" if writes => {
                common_dir.map(|dir| crate::path::join_shell_path(dir, &target.path))
            }
            id if id.starts_with("git.fetch_") => return false,
            _ => return true,
        };
        if let Some(path) = path {
            target.path = path;
        } else {
            missing_target = true;
        }
        true
    });
    if missing_target {
        bound.operation_semantics_unresolved = true;
        bound.residuals.push(caushell_profile::Residual::new(
            caushell_profile::ResidualKind::UnboundControlSurface,
            caushell_profile::ResidualSurface::Control,
            "Git fetch write location unresolved",
        ));
    }
}

fn commit_paths(
    gitdir: &str,
    common_dir: &str,
    objects: &str,
    index: &str,
) -> BTreeSet<String> {
    let mut paths = BTreeSet::from([objects.to_owned(), format!("{index}.lock")]);
    paths.extend(
        [
            "COMMIT_EDITMSG",
            "HEAD",
            "HEAD.lock",
            "logs/HEAD",
            "MERGE_HEAD",
            "MERGE_MSG",
            "MERGE_MODE",
            "SQUASH_MSG",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "AUTO_MERGE",
            "MERGE_RR",
            "sequencer",
            "refs",
        ]
        .map(|name| crate::path::join_shell_path(gitdir, name)),
    );
    paths.extend(
        ["refs", "logs/refs", "packed-refs", "packed-refs.lock", "rr-cache", "gc.log", "gc.pid"]
            .map(|name| crate::path::join_shell_path(common_dir, name)),
    );
    paths
}

fn bind_metadata_paths(bound: &mut BoundInvocation, paths: impl IntoIterator<Item = String>) {
    let Some(position) = bound.effects.iter().position(|effect| {
        effect.kind == EffectKind::WritePath
            && matches!(&effect.target, EffectTarget::ToolConventionPath(target)
                if target.convention == "git.repository_metadata")
    }) else {
        return;
    };
    let metadata = bound.effects.remove(position);
    bound.effects.extend(paths.into_iter().map(|path| {
        let mut effect = metadata.clone();
        if let EffectTarget::ToolConventionPath(target) = &mut effect.target {
            target.path = path;
        }
        effect
    }));
}

/// Called exactly once for each canonical invocation, before any source is
/// admitted. Native profile declarations select the configuration consumer.
pub(super) fn refresh(
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &mut RunnerContext,
) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    if resolved.bound.native_configuration_resolved {
        return;
    }
    let stash_paths = stash::explicit_pathspecs(&resolved.bound);
    let hook_kind = crate::support::git_hooks::hook_kind(&resolved.bound).or_else(|| {
        stash_paths.as_ref().map(|_| crate::support::git_hooks::GitHookKind::IndexUpdate)
    });
    let declared_index = declares_index(&resolved.bound);
    let history_search = searches_history_diffs(&resolved.bound);
    let writes_lost_found = resolved.bound.effects.iter().any(|effect| {
        matches!(&effect.target, EffectTarget::ToolConventionPath(target)
            if target.convention == "git.lost_found")
    });
    let filtered_file_hash = hashes_files_through_conversion(&resolved.bound);
    let fetch = declares_fetch_writes(&resolved.bound);
    let config_write = resolved.bound.form_id.as_str() == "write_local_config_value";
    let protected_patch = uses_protected_patch_paths(&resolved.bound);
    if !protected_patch
        && !declared_index
        && !history_search
        && !filtered_file_hash
        && hook_kind.is_none()
        && !writes_lost_found
        && !fetch
        && !config_write
    {
        return;
    }
    let diff = resolved.bound.subcommand_path == ["diff"];
    let commit = hook_kind == Some(crate::support::git_hooks::GitHookKind::Commit);
    let merge = hook_kind == Some(crate::support::git_hooks::GitHookKind::Merge);
    let selection = registry
        .lookup(&resolved.normalized_command_name)
        .profile
        .and_then(|profile| {
            caushell_profile::select_invocation(profile, &resolved.materialized_projection.invocation)
                .ok()
        });
    let control = |id| selection.as_ref().and_then(|selection| last_owned_control(selection, id));
    let patch_output = !diff
        || resolved.bound.operation_semantics_unresolved
        || !resolved.bound.residuals.is_empty()
        || selection.as_ref().is_none_or(diff_may_render_patch);
    let external_diff_enabled = patch_output && if diff {
        control("diff_external_control") != Some("--no-ext-diff")
    } else {
        control("diff_external_control") == Some("--ext-diff")
    };
    let textconv_enabled = patch_output && control("diff_textconv_control") != Some("--no-textconv");
    let bound = resolved.bound.clone();
    let command_index = program_command_index(entry);
    let parsed = &entry.parsed_scope;
    let mut observations = program_source_observations(registry, request, entry, records);
    apply_prior_git_effects(&mut observations, command_index, records, |record| {
        record.origin_kind == entry.origin_kind
            && record.parsed_scope == *parsed
            && (entry.origin_kind == ExecutionUnitOriginKind::TopLevel
                || record.parent_execution_node_id == entry.parent_execution_node_id)
    });
    let (shells, cwds) = super::super::compute_effective_cwd::source_scope_execution_cwds(
        parsed,
        request,
        &context.entry_cwd,
        &observations,
    );
    let scope_observations = context
        .source_scopes
        .iter()
        .map(|scope| {
            let mut obs = source_scope_observations(
                registry,
                request,
                &scope.parsed,
                scope.before_command_index,
                &scope.bindings,
            );
            apply_prior_git_effects(&mut obs, scope.before_command_index, records, |record| {
                record.origin_kind == ExecutionUnitOriginKind::TopLevel
                    && record.parsed_scope == scope.parsed
            });
            omit_prior_file_neutral_dispatches(
                registry, request, records, &mut obs, scope.before_command_index, |record| {
                    record.origin_kind == ExecutionUnitOriginKind::TopLevel
                        && record.parsed_scope == scope.parsed
                },
            );
            let cwds = super::super::compute_effective_cwd::source_scope_execution_cwds(
                &scope.parsed,
                request,
                &scope.entry_cwd,
                &obs,
            )
            .1;
            (obs, cwds)
        })
        .collect::<Vec<_>>();
    let mut cwd = shells.get(command_index).and_then(|c| {
        let k = c.known_cwds();
        (k.len() == 1 && !c.has_unknown() && c.bounded_roots().is_empty()).then(|| k[0].to_string())
    });
    let directories = decoded_task_arguments(&bound, "working_directory");
    if let Some(directories) = directories {
        for dir in directories {
            if !dir.is_empty() {
                cwd = if dir.starts_with('/') {
                    Some(dir)
                } else {
                    cwd.as_ref().map(|base| format!("{}/{dir}", base.trim_end_matches('/')))
                };
            }
        }
    } else {
        cwd = None;
    }
    let environment = crate::support::execution_environment(
        &entry.bindings,
        parsed,
        &entry.command_ref,
    );
    if config_write
        && !bound.applied_modifiers.iter().any(|id| id.as_str() == "local_scope")
        && let Some(path) = environment.scalar("GIT_CONFIG").transpose()
    {
        let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else { return };
        match path {
            Ok(file) => bind_convention_path(&mut resolved.bound, "git.local_config", file),
            Err(_) => resolved.bound.operation_semantics_unresolved = true,
        }
        resolved.bound.native_configuration_resolved = true;
        return;
    }
    let home = environment.scalar("HOME").ok().flatten().map(str::to_owned);
    let spelling = entry
        .parsed_scope
        .commands
        .get(command_index)
        .and_then(|c| c.command_name.as_deref());
    let filesystem = ctx.filesystem_view();
    let entry_content =
        crate::support::current_file_content_at_entry(request, filesystem.as_ref());
    let count = ctx
        .evidence
        .iter()
        .filter_map(|e| {
            if let caushell_types::EvidenceKind::ToolConfigParse(e) = &e.kind {
                Some(e.files.len())
            } else {
                None
            }
        })
        .sum::<usize>();
    let mut inputs = Inputs {
        view: filesystem.clone(),
        visible: Box::new(|p| {
            // Start from the request's entry view, then apply source-visible
            // effects from the enclosing scopes and the current command list.
            let mut content = entry_content.clone();
            for (scope, (observations, cwds)) in
                context.source_scopes.iter().zip(&scope_observations)
            {
                content = Some(crate::support::static_file_content_before_scoped_command(
                    caushell_query::QuerySession::from_session(&session),
                    registry,
                    request,
                    &scope.parsed,
                    scope.before_command_index,
                    &[p],
                    observations,
                    cwds,
                    content,
                    None,
                    Some(&filesystem),
                ));
            }
            source_visible_file_content(
                registry,
                session,
                request,
                parsed,
                command_index,
                &[p],
                &observations,
                &cwds,
                &[],
                content,
                None,
                Some(&filesystem),
            )
        }),
        paths: vec![],
        evidence: ToolConfigParseEvidence {
            unresolved_inputs: Vec::new(),
            node_id: entry.source_node_id.0.clone(),
            command: entry.rendered_command_text.clone(),
            complete: true,
            files: vec![],
            directories: vec![],
            namespace_observations: vec![],
            options: vec![],
            errors: vec![],
        },
        stack: vec![],
        remaining_files: 128usize.saturating_sub(count),
        remaining_bytes: 1048576,
        home,
        convention: String::new(),
        source_conventions: BTreeMap::new(),
        configuration_locations: None,
    };
    let cwd = cwd.as_deref().and_then(|path| inputs.working_directory(path));
    let mut repository = repository::Repository::Unknown;
    if let Some(base) = &cwd
        && environment.scalar("GIT_DIR") == Ok(None)
    {
        let mut candidates = scope_observations
            .iter()
            .filter_map(|(obs, cwds)| {
                crate::support::git_hooks::observed_repository_root(base, obs, cwds)
            })
            .collect::<Vec<_>>();
        candidates.extend(crate::support::git_hooks::observed_repository_root(
            base,
            &observations,
            &cwds,
        ));
        let initialized = candidates.into_iter().max_by_key(String::len);
        repository = repository::discover(&mut inputs, base, &environment, initialized.as_deref());
    }
    let (mut root, discovered) = match &repository {
        repository::Repository::WorkTree { root, layout } => (Some(root.clone()), Some(layout)),
        repository::Repository::Bare(layout) => (None, Some(layout)),
        repository::Repository::Initialized(root) => (Some(root.clone()), None),
        _ => (None, None),
    };
    let mut state = GitConfiguration::default();
    let mut named_inputs = Vec::new();
    let base = cwd.as_deref().unwrap_or(request.shell_state_before.cwd());
    let system_config = if spelling == Some("git") {
        request.shell_state_before.git_system_config.as_deref()
    } else {
        None
    };
    let nonlocal = if config_write {
        Vec::new()
    } else {
        crate::support::git_hooks::git_nonlocal_config_sources(&environment, base, system_config)
    };
    for source in nonlocal {
        named_inputs.push(caushell_profile::ConfiguredInputSource {
            id: source.slot_name.into(),
            path: source.resolution.clone(),
        });
        inputs.convention = source.convention.into();
        inputs
            .evidence
            .options
            .push(caushell_types::ToolConfigOptionEvidence {
                path: source
                    .resolution
                    .concrete_path()
                    .unwrap_or("<unresolved>")
                    .into(),
                line: 0, // Environment-selected source, not a config-file line.
                order: inputs.evidence.options.len(),
                option: format!("{}:{}", source.convention, source.slot_name),
                argument_sha256: None,
            });
        if let Some(path) = source.resolution.concrete_path() {
            inputs.file(&mut state, path, 0)
        } else {
            inputs.record_configuration_location(source.resolution.clone());
            inputs.paths.push(source.resolution);
            state.unresolved("Git configuration environment source unresolved");
        }
    }
    let mut local = None;
    match environment.scalar("GIT_DIR") {
        Ok(Some(dir)) => {
            root = cwd.clone(); // Explicit GIT_DIR bypasses repository discovery.
            local = if dir.starts_with('/') {
                Some(crate::path::normalize_shell_path(dir))
            } else {
                cwd.as_ref().map(|b| absolute(b, dir))
            };
        }
        Ok(None) => {
            local = match &repository {
                repository::Repository::Initialized(root) => {
                    Some(crate::path::join_shell_path(root, ".git"))
                }
                _ => None,
            };
        }
        Err(reason) => state.unresolved(reason),
    }
    let mut common_dir = None;
    let mut resolved_gitdir = None;
    if let Some(layout) = discovered {
        common_dir = Some(layout.common.clone());
        resolved_gitdir = Some(layout.gitdir.clone());
    } else if let Some(mut gitdir) = local {
        let mut gitdir_known = true;
        if matches!(
            inputs.view.entry(&gitdir),
            caushell_types::FilesystemEntry::File
        ) {
            match inputs.read(&gitdir) {
                Content::Known(pointer) => match pointer
                    .trim()
                    .strip_prefix("gitdir: ")
                    .filter(|v| !v.is_empty() && !v.contains('\n'))
                {
                    Some(path) => {
                        gitdir = absolute(gitdir.rsplit_once('/').map_or(base, |(p, _)| p), path)
                    }
                    None => {
                        gitdir_known = false;
                        state.unresolved("Git directory pointer malformed");
                    }
                },
                _ => {
                    gitdir_known = false;
                    state.unresolved("Git directory pointer unavailable");
                }
            }
        }
        common_dir = match environment.scalar("GIT_COMMON_DIR") {
            Ok(Some(path)) => cwd.as_ref().map(|cwd| absolute(cwd, path)),
            Ok(None) if gitdir_known => match inputs.read(&crate::path::join_shell_path(&gitdir, "commondir")) {
                Content::Absent => Some(gitdir.clone()),
                Content::Known(path) if !path.trim().is_empty() && !path.trim().contains('\n') => {
                    Some(absolute(&gitdir, path.trim()))
                }
                _ => None,
            },
            _ => None,
        };
        if common_dir.is_some() {
            resolved_gitdir = Some(gitdir);
        }
    }
    let no_repository = matches!(repository, repository::Repository::Absent)
        && environment.scalar("GIT_DIR") == Ok(None);
    if config_write {
        let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else { return };
        if let Some(common) = &common_dir {
            let path = crate::path::join_shell_path(common, "config");
            bind_convention_path(&mut resolved.bound, "git.local_config", &path);
        } else if !no_repository {
            resolved.bound.operation_semantics_unresolved = true;
        }
        resolved.bound.native_configuration_resolved = true;
        return;
    }
    if let (Some(gitdir), Some(common)) = (&resolved_gitdir, &common_dir) {
        inputs.convention = "git.local_config".into();
        inputs.file(&mut state, &crate::path::join_shell_path(common, "config"), 0);
        match state.get("extensions.worktreeconfig") {
            GitConfigValue::Absent => (),
            GitConfigValue::Known { value, .. } => match git_boolean(value.as_deref()) {
                Some(true) => {
                    inputs.convention = "git.worktree_config".into();
                    inputs.file(
                        &mut state,
                        &crate::path::join_shell_path(gitdir, "config.worktree"),
                        0,
                    )
                }
                Some(false) => (),
                None => state.unresolved("Git worktree configuration mode invalid"),
            },
            GitConfigValue::Unknown { reason } => state.unresolved(reason),
        }
    } else if !no_repository {
        state.unresolved("Git repository/configuration location unresolved");
    }
    environment_pairs(&mut state, &environment, &mut inputs);
    let overrides = cli_pairs(&bound, &environment);
    match &overrides {
        Ok(pairs) => {
            for (k, v) in pairs {
                inputs.overlay(&mut state, k, v.clone(), "<Git command-line config>")
            }
        }
        Err(reason) => state.unresolved(reason.clone()),
    }
    // A helper executes from Git's work tree, not the caller's subdirectory.
    // Explicit environment/core selectors must not silently retain that cwd.
    match environment.scalar("GIT_WORK_TREE") {
        Ok(Some(path)) => root = cwd.as_ref().map(|cwd| absolute(cwd, path)),
        Ok(None) => match state.get("core.worktree") {
            GitConfigValue::Known {
                value: Some(path), ..
            } => {
                root = native_pathname(&path, inputs.home.as_deref())
                    .and_then(|path| resolved_gitdir.as_ref().map(|base| absolute(base, &path)))
            }
            GitConfigValue::Absent => (),
            _ => root = None,
        },
        Err(_) => root = None,
    }
    let writes_index = merge || matches!(
        hook_kind,
        Some(crate::support::git_hooks::GitHookKind::CheckoutPaths
            | crate::support::git_hooks::GitHookKind::IndexUpdate
            | crate::support::git_hooks::GitHookKind::Commit)
    );
    let index_path = if writes_index && !no_repository {
        match environment.scalar("GIT_INDEX_FILE") {
            Ok(None) => resolved_gitdir
                .as_deref()
                .map(|dir| crate::path::join_shell_path(dir, "index")),
            Ok(Some(path)) => {
                let (parent, name) = path.rsplit_once('/').unwrap_or((".", path));
                let dir = if path.starts_with('/') {
                    inputs.working_directory(if parent.is_empty() { "/" } else { parent })
                } else {
                    root.as_ref().and_then(|root| inputs.working_directory(&format!("{root}/{parent}")))
                };
                dir.filter(|_| !matches!(name, "" | "." | ".."))
                    .map(|dir| crate::path::join_shell_path(&dir, name))
            }
            Err(_) => None,
        }
    } else {
        None
    };
    // Signing and applying a merge autostash can go beyond the native
    // index, object and reference writes described here.
    let plain_commit_metadata = commit
        && !resolved.bound.applied_modifiers.iter().any(|m| m.as_str() == "commit_signing")
        && (resolved.bound.applied_modifiers.iter().any(|m| m.as_str() == "commit_no_signing")
            || match state.get("commit.gpgsign") {
                GitConfigValue::Absent => true,
                GitConfigValue::Known { value, .. } => git_boolean(value.as_deref()) == Some(false),
                GitConfigValue::Unknown { .. } => false,
            })
        && match state.get("extensions.refstorage") {
            GitConfigValue::Absent => true,
            GitConfigValue::Known { value, .. } => value.as_deref() == Some("files"),
            GitConfigValue::Unknown { .. } => false,
        }
        && resolved_gitdir.as_ref().is_some_and(|gitdir| {
            matches!(
                inputs.entry(&crate::path::join_shell_path(gitdir, "MERGE_AUTOSTASH")),
                caushell_types::FilesystemEntry::Missing
            )
        });
    let stash_writes = stash_paths.as_deref().and_then(|paths| {
        let cwd = cwd.as_deref()?;
        let root = root.as_deref()?;
        let gitdir = resolved_gitdir.as_deref()?;
        let common = common_dir.as_deref()?;
        let index = index_path.as_deref()?;
        let case_sensitive = match environment.scalar("GIT_ICASE_PATHSPECS") {
            Ok(None) => true,
            Ok(Some(value)) => git_boolean(Some(value)) == Some(false),
            Err(_) => false,
        };
        if !case_sensitive {
            return None;
        }
        let worktree = stash::worktree_writes(cwd, root, paths)?;
        let objects = match environment.scalar("GIT_OBJECT_DIRECTORY") {
            Ok(Some(path)) if !path.is_empty() => absolute(cwd, path),
            Ok(None) => crate::path::join_shell_path(common, "objects"),
            _ => return None,
        };
        let objects = inputs.working_directory(&objects)?;
        Some((worktree, stash::administrative_writes(common, gitdir, index, &objects)))
    });
    let index_use = diff_index_use(registry, resolved, root.as_deref(), cwd.as_deref(), &mut inputs);
    let index = declared_index && !no_repository && index_use != IndexUse::Never;
    let mut sources = Vec::new();
    if index {
        let mut value = state.get("core.fsmonitor");
        if value == GitConfigValue::Absent {
            value = match environment.scalar("GIT_TEST_FSMONITOR") {
                Ok(None | Some("")) => GitConfigValue::Absent,
                Ok(Some(v)) => GitConfigValue::Known {
                    value: Some(v.into()),
                    source: "<GIT_TEST_FSMONITOR>".into(),
                },
                Err(reason) => GitConfigValue::Unknown { reason },
            };
        }
        let input=match value {
            GitConfigValue::Absent=>None,
            // The native environment fallback is a raw hook command, not a
            // boolean or git_config_pathname value (fsmonitor-settings.c).
            GitConfigValue::Known{value,source} if source=="<GIT_TEST_FSMONITOR>" =>
                Some((source, ConfiguredExecutionValue::Command{text:value.unwrap()})),
            GitConfigValue::Known{value,source}=>match git_boolean(value.as_deref()) {
                Some(false)=>None,
                Some(true)=>Some((source,ConfiguredExecutionValue::Unknown{detail:"Git built-in filesystem monitor service may start; runtime/platform capability is not proven".into()})),
                None=>Some((source,native_pathname(value.as_deref().unwrap(), inputs.home.as_deref())
                    .map(|text| ConfiguredExecutionValue::Command{text})
                    .unwrap_or_else(|| ConfiguredExecutionValue::Unknown{detail:"Git native pathname interpolation unresolved".into()}))),
            },
            GitConfigValue::Unknown{reason}=>Some(("<unresolved Git config>".into(),ConfiguredExecutionValue::Unknown{detail:reason})),
        };
        if let Some((config_source, mut value)) = input {
            // Two unresolved diff operands may be revisions rather than index
            // inputs. Keep a conditional source opaque, never invent execution.
            if bound.operation_semantics_unresolved
                || !bound.residuals.is_empty()
                || matches!(index_use, IndexUse::May | IndexUse::MayInRepository)
            {
                value=ConfiguredExecutionValue::Unknown{detail:"Git diff index use depends on unresolved native revision/path interpretation".into()};
            }
            sources.push(ConfiguredExecutionSource {
                id: "git-config:core.fsmonitor".into(),
                may_execute: true,
                config_source,
                value,
                cwd: root.clone(),
            });
        }
    }
    if diff || history_search {
        if external_diff_enabled {
            let mut values = Vec::new();
            match environment.scalar("GIT_EXTERNAL_DIFF") {
                Ok(Some(value)) => values.push((
                    "<GIT_EXTERNAL_DIFF>".to_owned(),
                    ConfiguredExecutionValue::Command { text: value.into() },
                )),
                Ok(None) => match state.get("diff.external") {
                    GitConfigValue::Absent => (),
                    GitConfigValue::Known {
                        value: Some(value),
                        source,
                    } => values.push((source, ConfiguredExecutionValue::Command { text: value })),
                    GitConfigValue::Known { .. } => values.push((
                        "<diff.external>".into(),
                        ConfiguredExecutionValue::Unknown {
                            detail: "Git external diff command has an invalid value".into(),
                        },
                    )),
                    GitConfigValue::Unknown { reason } => values.push((
                        "<unresolved Git config>".into(),
                        ConfiguredExecutionValue::Unknown { detail: reason },
                    )),
                },
                Err(reason) => values.push((
                    "<GIT_EXTERNAL_DIFF>".into(),
                    ConfiguredExecutionValue::Unknown { detail: reason },
                )),
            }
            for (config_source, value) in values {
                sources.push(ConfiguredExecutionSource {
                    id: "git-config:diff.external".into(),
                    may_execute: true,
                    config_source,
                    value,
                    cwd: if no_repository {
                        cwd.clone()
                    } else {
                        root.clone()
                    },
                });
            }
        }
        let drivers = state.configured_driver_keys();
        let driver_may_execute = drivers.iter().any(|k| {
            external_diff_enabled && k.ends_with(".command")
                || textconv_enabled && k.ends_with(".textconv")
        });
        if driver_may_execute
            || ((external_diff_enabled || textconv_enabled) && !state.is_complete())
        {
            sources.push(ConfiguredExecutionSource { id: "git-config:diff.driver".into(), may_execute: true,
                config_source: "<Git attribute-selected diff driver>".into(), cwd: root.clone(),
                value: ConfiguredExecutionValue::Unknown { detail: "Git attribute-selected external diff/textconv applicability is not proven; native driver configuration remains executable".into() } });
        }
    }
    // Checking worktree modifications can hash the file through the same
    // Git attributes-selected content conversion used by diff and status.
    let checks_modified_paths = bound.subcommand_path == ["ls-files"]
        && bound.form_id.as_str() == "list_modified_worktree_paths";
    let writes_worktree = merge || hook_kind == Some(crate::support::git_hooks::GitHookKind::CheckoutPaths);
    if !no_repository
        && (bound.subcommand_path == ["diff"]
            || bound.subcommand_path == ["blame"]
            || bound.subcommand_path == ["status"]
            || bound.subcommand_path == ["add"]
            || checks_modified_paths
            || filtered_file_hash
            || stash_writes.is_some()
            || writes_worktree)
        && (!state.conversion_filter_keys().is_empty()
            || ((writes_worktree || stash_writes.is_some()) && state.has_smudge_filter())
            || !state.is_complete())
    {
        sources.push(ConfiguredExecutionSource { id: "git-config:conversion_filter".into(), may_execute: true,
            config_source: "<Git attribute-selected conversion filter>".into(), cwd: root.clone(),
            value: ConfiguredExecutionValue::Unknown { detail: "Git conversion-filter applicability and protocol are not proven; disabling external diff/textconv does not attest all conversion sources".into() } });
    }
    if let Some(kind) = hook_kind {
        let (hook_root, config_source, convention) = match state.get("core.hookspath") {
            GitConfigValue::Absent => (
                common_dir
                    .as_ref()
                    .map(|r| crate::path::join_shell_path(r, "hooks")),
                common_dir
                    .as_ref()
                    .map(|r| crate::path::join_shell_path(r, "config"))
                    .unwrap_or_default(),
                "git.default_hooks".into(),
            ),
            GitConfigValue::Known {
                value: Some(path),
                source,
            } => {
                let hook_root = (!path.is_empty())
                    .then(|| native_pathname(&path, inputs.home.as_deref()))
                    .flatten()
                    .and_then(|path| {
                        if path.starts_with('/') {
                            Some(crate::path::normalize_shell_path(&path))
                        } else {
                            root.as_ref().map(|r| absolute(r, &path))
                        }
                    });
                let convention = inputs
                    .source_conventions
                    .get(&source)
                    .cloned()
                    .unwrap_or_else(|| "git.command_config".into());
                (hook_root, source, convention)
            }
            _ => (
                None,
                "<unresolved Git config>".into(),
                "git.unknown_config".into(),
            ),
        };
        if hook_root.as_deref() != Some("/dev/null") {
            for stage in crate::support::git_hooks::git_hook_stages(&bound, kind) {
                let path = hook_root.as_ref().map_or_else(
                    || PathResolution::UnsupportedDynamicText {
                        text: "Git hook configuration source is unresolved".into(),
                    },
                    |root| PathResolution::DerivedConcrete {
                        path: crate::path::join_shell_path(root, stage),
                        basis: caushell_types::DerivedPathBasis::ConfigDerivedRoot {
                            config_path: config_source.clone(),
                            convention: convention.clone(),
                            key: "core.hooksPath".into(),
                            value: root.clone(),
                        },
                        rule: caushell_types::DerivedPathRule::ChildUnder {
                            relative_path: stage.into(),
                        },
                    },
                );
                sources.push(ConfiguredExecutionSource {
                    id: format!("git-hook:{stage}"),
                    may_execute: true,
                    config_source: config_source.clone(),
                    value: ConfiguredExecutionValue::File {
                        path,
                        native_argv0: None,
                        hook_stage: Some(stage.into()),
                        body: None,
                    },
                    cwd: root.clone(),
                });
            }
        }
    }
    // Resolve file-backed programs once as source records. Consumers never
    // reopen their configuration or script bytes using a different snapshot.
    for source in &mut sources {
        if let ConfiguredExecutionValue::Command { text } = &source.value {
            let shell = text
                .chars()
                .any(|c| "|&;<>()$`\\\"' \t\n*?[#~=%".contains(c));
            if !shell && text.contains('/') {
                let path = if text.starts_with('/') {
                    PathResolution::Concrete {
                        path: crate::path::normalize_shell_path(text),
                    }
                } else {
                    source.cwd.as_deref().map_or_else(
                        || PathResolution::UnsupportedDynamicText {
                            text: "Git configured executable cwd unknown".into(),
                        },
                        |cwd| PathResolution::Concrete {
                            path: absolute(cwd, text),
                        },
                    )
                };
                source.value = ConfiguredExecutionValue::File {
                    path,
                    native_argv0: Some(text.clone()),
                    hook_stage: None,
                    body: None,
                };
            }
        }
    }
    for source in &mut sources {
        let ConfiguredExecutionValue::File {
            path,
            hook_stage,
            body,
            ..
        } = &mut source.value
        else {
            continue;
        };
        let Some(path) = path.concrete_path() else {
            continue;
        };
        if hook_stage.is_some() {
            let access = entry_content
                .as_ref()
                .and_then(|_| inputs.hook_access_at_entry(path));
            let live = access
                .as_ref()
                .map(|(resolved, access)| (resolved.as_str(), *access, &filesystem));
            let mut disabled = access.as_ref().map_or_else(
                || historical_nonexecutable(registry, session, request, path),
                |(_, access)| !access.executable,
            );
            for (scope, (obs, cwds)) in context.source_scopes.iter().zip(&scope_observations) {
                disabled = crate::support::git_hooks::hook_explicitly_nonexecutable(
                    path,
                    &scope.parsed,
                    scope.before_command_index,
                    obs,
                    cwds,
                    request.home.as_deref(),
                    disabled,
                    live,
                );
            }
            if crate::support::git_hooks::hook_explicitly_nonexecutable(
                path,
                parsed,
                command_index,
                &observations,
                &cwds,
                request.home.as_deref(),
                disabled,
                live,
            ) {
                source.may_execute = false;
                continue;
            }
        }
        match inputs.read(path) {
            Content::Absent => source.may_execute = false,
            Content::Known(text) => {
                *body = Some(text);
            }
            Content::Unknown(reason) => {
                inputs.evidence.errors.push(reason);
            }
        }
    }
    if inputs
        .evidence
        .namespace_observations
        .iter()
        .any(|o| o.source != inputs.view.source() || inputs.view.entry(&o.path) != o.entry)
    {
        state.unresolved("Git configuration/discovery namespace changed during resolution");
        sources.push(ConfiguredExecutionSource {
            id: "git-config:changed_snapshot".into(),
            config_source: "<Git configuration snapshot>".into(),
            may_execute: true,
            cwd: root.clone(),
            value: ConfiguredExecutionValue::Unknown {
                detail: "Git configuration/discovery namespace changed during resolution".into(),
            },
        });
    }
    inputs.evidence.unresolved_inputs = state.unresolved_reasons().to_vec();
    for source in &sources {
        if let ConfiguredExecutionValue::Unknown { detail } = &source.value {
            if !inputs.evidence.unresolved_inputs.contains(detail) {
                inputs.evidence.unresolved_inputs.push(detail.clone());
            }
        }
    }
    inputs.evidence.complete = state.is_complete()
        && inputs.evidence.errors.is_empty()
        && sources.iter().all(|source| {
            !source.may_execute
                || match &source.value {
                    ConfiguredExecutionValue::Unknown { .. } => false,
                    ConfiguredExecutionValue::File { path, body, .. } => {
                        path.concrete_path().is_some() && body.is_some()
                    }
                    ConfiguredExecutionValue::Command { .. } => true,
                }
        });
    if protected_patch && let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result {
        // The native patch path check protects .git. A configured conversion
        // helper has its own effects and cannot prove that exclusion.
        if inputs.evidence.complete
            && state.conversion_filter_keys().is_empty()
            && !state.has_smudge_filter()
        {
            for effect in resolved.bound.effects.iter_mut().filter(|effect| writes_patch_worktree(effect)) {
                effect.excluded_path_component = Some(".git");
            }
        }
        resolved.bound.native_configuration_resolved = true;
    } else if let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result {
        if bound.subcommand_path == ["checkout"] {
            bind_checkout(
                &mut resolved.bound,
                &mut inputs,
                base,
                root.as_deref(),
                resolved_gitdir.as_deref(),
                common_dir.as_deref(),
            );
        }
        if let Some((worktree, metadata)) = stash_writes {
            stash::bind_paths(&mut resolved.bound, worktree, metadata);
        }
        if fetch || plain_commit_metadata || merge {
            let objects = match environment.scalar("GIT_OBJECT_DIRECTORY") {
                Ok(Some(path)) if !path.is_empty() => cwd.as_ref().map(|base| absolute(base, path)),
                Ok(None) => common_dir.as_ref().map(|dir| crate::path::join_shell_path(dir, "objects")),
                _ => None,
            };
            if fetch {
                bind_fetch_paths(
                    &mut resolved.bound,
                    resolved_gitdir.as_deref(),
                    common_dir.as_deref(),
                    objects.as_deref(),
                    no_repository,
                );
            } else if let (Some(gitdir), Some(common), Some(objects), Some(index)) = (
                resolved_gitdir.as_deref(),
                common_dir.as_deref(),
                objects.as_deref(),
                index_path.as_deref(),
            ) {
                if merge {
                    if root.is_some() {
                        bind_worktree_scope(&mut resolved.bound, base, root.as_deref());
                    } else {
                        resolved.bound.operation_semantics_unresolved = true;
                    }
                    let paths = stash::administrative_writes(common, gitdir, index, objects);
                    bind_metadata_paths(&mut resolved.bound, paths);
                } else {
                    let paths = commit_paths(gitdir, common, objects, index);
                    bind_metadata_paths(&mut resolved.bound, paths);
                }
            }
        }
        if let Some(index_path) = index_path {
            bind_convention_path(&mut resolved.bound, "git.index", &index_path);
        } else if writes_index && !no_repository {
            resolved.bound.operation_semantics_unresolved = true;
            resolved.bound.residuals.push(caushell_profile::Residual::new(
                caushell_profile::ResidualKind::UnboundControlSurface,
                caushell_profile::ResidualSurface::Control,
                "Git index location unresolved",
            ));
        }
        if writes_lost_found {
            if let Some(common) = &common_dir {
                for effect in &mut resolved.bound.effects {
                    if let EffectTarget::ToolConventionPath(target) = &mut effect.target
                        && target.convention == "git.lost_found"
                    {
                        target.path = crate::path::join_shell_path(common, &target.path);
                    }
                }
            } else if no_repository {
                resolved.bound.effects.retain(|effect| {
                    !matches!(&effect.target, EffectTarget::ToolConventionPath(target)
                        if target.convention == "git.lost_found")
                });
            } else {
                resolved.bound.operation_semantics_unresolved = true;
                resolved.bound.residuals.push(caushell_profile::Residual::new(
                    caushell_profile::ResidualKind::UnboundControlSurface,
                    caushell_profile::ResidualSurface::Control,
                    "Git lost-found directory unresolved",
                ));
            }
        }
        if sources.iter().any(|s| s.may_execute) {
            resolved.bound.effects.push(caushell_profile::Effect::new(
                EffectKind::ExecuteConfigDefinedTask,
            ));
        }
        let no_index_possible = matches!(index_use, IndexUse::Never | IndexUse::May) || no_repository;
        if bound.subcommand_path == ["diff"]
            && (no_index_possible || index_use == IndexUse::MayInRepository)
        {
            // Keep operand reads when a token may be either a revision or
            // a path. Only no-index mode reads stdin or walks on-disk trees.
            if let Some(mut paths) = diff_file_operands(&bound) {
                let recursive_or_unknown = no_index_possible && paths.values.iter().any(|v| {
                    match caushell_profile::project_value(
                        &caushell_profile::ValueProjection::Identity,
                        v,
                    ) {
                        Some(caushell_profile::SemanticValueResolution::Known(path))
                            if path == "-" =>
                        {
                            false
                        }
                        Some(caushell_profile::SemanticValueResolution::Known(path)) => {
                            let path = if path.starts_with('/') {
                                Some(path)
                            } else {
                                cwd.as_ref().map(|base| absolute(base, &path))
                            };
                            path.is_none_or(|path| {
                                !matches!(
                                    inputs.entry(&path),
                                    caushell_types::FilesystemEntry::File
                                        | caushell_types::FilesystemEntry::Missing
                                )
                            })
                        }
                        _ => true,
                    }
                });
                if recursive_or_unknown {
                    resolved.bound.operation_semantics_unresolved = true;
                    resolved.bound.residuals.push(caushell_profile::Residual::new(caushell_profile::ResidualKind::UnboundControlSurface,
                        caushell_profile::ResidualSurface::Control, "native no-index directory/unknown operand has unproved recursive data effects"));
                }

                let stdin = no_index_possible && paths.values.iter().any(is_stdin_operand);
                if stdin {
                    paths.values.retain(|v| !is_stdin_operand(v));
                }
                paths.name = SlotName::new("native_diff_files");
                paths.semantic = SemanticType::Path(caushell_profile::PathSemantic {
                    role: PathRole::Read,
                    purpose: Some(PathPurpose::GenericOperand),
                });
                let mut read = caushell_profile::Effect::new(EffectKind::ReadPath);
                read.target = EffectTarget::Slot(paths.name.clone());
                resolved.bound.bound_parameters.push(paths);
                resolved.bound.effects.push(read);
                if stdin {
                    let mut consume = caushell_profile::Effect::new(EffectKind::ConsumeStdin);
                    consume.target = EffectTarget::ImplicitInput(
                        caushell_profile::ImplicitInputSource::StdinData,
                    );
                    resolved.bound.effects.push(consume);
                    resolved.bound.bound_implicit_inputs.push(
                        caushell_profile::BoundImplicitInput::new(
                            caushell_profile::ImplicitInputSource::StdinData,
                            SemanticType::PlainValue,
                        ),
                    );
                }
                if let Some(stream) = &mut resolved.bound.stream_contract {
                    stream.stdin_mode = caushell_profile::StreamInputMode::DeclaredEffects;
                    if sources.iter().all(|s| !s.may_execute) {
                        stream.stdout_dependency = caushell_types::StreamDataDependency::Inputs;
                    }
                }
            }
            if index_use == IndexUse::Never || no_repository {
                resolved.bound.effects.retain(|e| !matches!(&e.target, EffectTarget::ToolConventionPath(t) if e.kind == EffectKind::ReadPath && t.convention == "git.index"));
            }
        }
        resolved.bound.configured_execution_sources = sources;
        named_inputs.extend(inputs.paths.iter().enumerate().map(|(i, path)| {
            caushell_profile::ConfiguredInputSource {
                id: format!("git_configuration_input_{i}"),
                path: path.clone(),
            }
        }));
        resolved.bound.configured_inputs = named_inputs;
        resolved.bound.native_configuration_resolved = true;
    }
    if let Some(locations) = inputs.configuration_locations.take() {
        super::super::configuration_policy::record_native_config_locations(
            ctx,
            &inputs.evidence.node_id,
            &inputs.evidence.command,
            locations,
        );
    }
    ctx.add_evidence(caushell_types::Evidence {
        rule_id: caushell_types::RuleId::SelectionError,
        summary: if inputs.evidence.complete {
            "Git execution sources resolved at the canonical invocation".into()
        } else {
            "Git execution sources are incomplete at the canonical invocation".into()
        },
        kind: caushell_types::EvidenceKind::ToolConfigParse(inputs.evidence),
    });
}

pub(super) fn frontier_entries(
    _registry: &ProfileRegistry,
    _session: SessionView<'_>,
    _request: &CheckRequest,
    entry: &ExpandedFrontierEntry,
    resolved: &caushell_profile::ResolvedInvocationArtifact,
    context: &ProgramSourceContext,
    _ctx: &mut RunnerContext,
) -> Vec<FrontierEntry> {
    if !resolved.bound.native_configuration_resolved {
        return Vec::new();
    }
    let index = program_command_index(entry);
    let parsed = &entry.parsed_scope;
    let environment = crate::support::execution_environment(
        &entry.bindings,
        parsed,
        &entry.command_ref,
    );
    let mut base_bindings = environment.projected_bindings();
    base_bindings.enter_child_shell_environment();
    // Native helpers receive Git's own protocol/hook arguments, never the
    // caller shell's positional frame. Unmodeled protocol values stay data.
    base_bindings.forget_positional_parameters();
    // Git serializes -c/--config-env into the environment inherited by helpers.
    // An unresolved serialization remains unknown rather than disappearing.
    match (
        environment.scalar("GIT_CONFIG_PARAMETERS"),
        cli_pairs(&resolved.bound, &environment),
    ) {
        (Ok(inherited), Ok(pairs)) => {
            let mut text = inherited.unwrap_or("").to_owned();
            for (k, v) in pairs {
                if !text.is_empty() {
                    text.push(' ');
                }
                let item = v.map_or(k.clone(), |v| format!("{k}={v}"));
                text.push('\'');
                text.push_str(&item.replace('\'', "'\\''"));
                text.push('\'');
            }
            base_bindings.set_child_environment_value(
                "GIT_CONFIG_PARAMETERS",
                caushell_profile::SessionValue::exact_scalar(text),
            );
        }
        _ => base_bindings.set_child_environment_value(
            "GIT_CONFIG_PARAMETERS",
            caushell_profile::SessionValue::opaque_dynamic(
                "native Git configuration parameters unresolved",
            ),
        ),
    }
    let parent_ref = if entry.origin_kind == ExecutionUnitOriginKind::TopLevel {
        NestedPayloadParentRef::RootCommand {
            command_index: entry.command_ref.command_index,
        }
    } else {
        NestedPayloadParentRef::DerivedInvocation {
            node_id: entry.source_node_id.clone(),
        }
    };
    let scopes = extended_payload_source_scopes(
        &context.source_scopes,
        parsed,
        index,
        program_scope_bindings(entry),
        &context.entry_cwd,
    );
    let mut result = Vec::new();
    for source in &resolved.bound.configured_execution_sources {
        if !source.may_execute {
            continue;
        }
        let mut bindings = base_bindings.clone();
        let (language, input, payload_source, config_path, positional) = match &source.value {
            // The reason is retained by ToolConfigParseEvidence. It is not program text.
            ConfiguredExecutionValue::Unknown { .. } => (
                PayloadLanguage::Opaque,
                RecursivePayloadInput::ImplicitInput {
                    source: caushell_profile::ImplicitInputSource::ToolConfiguration,
                    domain: None,
                },
                PayloadSource::DynamicReference,
                source.config_source.clone(),
                None,
            ),
            ConfiguredExecutionValue::Command { text } => {
                // prepare_shell_cmd adds "$@" when native arguments are passed.
                // No metacharacters means direct execvp, not shell builtins.
                let shell = text
                    .chars()
                    .any(|c| "|&;<>()$`\\\"' \t\n*?[#~=%".contains(c));
                let code = if shell {
                    format!("{text} \"$@\"")
                } else {
                    format!(
                        "env -- {} \"$@\"",
                        crate::support::config_tasks::quote_task_argument(text)
                    )
                };
                bindings.forget_positional_parameters();
                bindings.set_shell_program_name(Some(
                    caushell_profile::SessionValue::exact_scalar(text),
                ));
                (
                    PayloadLanguage::Sh,
                    RecursivePayloadInput::LiteralText { text: code },
                    PayloadSource::InlineString,
                    source.config_source.clone(),
                    None,
                )
            }
            ConfiguredExecutionValue::File {
                path,
                native_argv0,
                hook_stage,
                body,
            } => {
                let spelling = path
                    .concrete_path()
                    .unwrap_or("<unresolved Git configured program>")
                    .to_owned();
                bindings.set_shell_program_name(
                    native_argv0
                        .as_ref()
                        .map(caushell_profile::SessionValue::exact_scalar),
                );
                let positional = hook_stage
                    .as_deref()
                    .filter(|s| {
                        matches!(
                            *s,
                            "pre-commit" | "post-commit" | "pre-applypatch" | "post-applypatch"
                                | "pre-merge-commit"
                        )
                    })
                    .map(|_| Vec::new());
                match body {
                    Some(body) => (
                        crate::support::git_hooks::hook_language(body),
                        RecursivePayloadInput::LiteralText { text: body.clone() },
                        PayloadSource::InlineString,
                        spelling,
                        positional,
                    ),
                    None => (
                        PayloadLanguage::Opaque,
                        RecursivePayloadInput::ImplicitInput {
                            source: caushell_profile::ImplicitInputSource::ToolConfiguration,
                            domain: None,
                        },
                        PayloadSource::DynamicReference,
                        spelling,
                        positional,
                    ),
                }
            }
        };
        result.push(FrontierEntry {
            parent_ref: parent_ref.clone(),
            root_command_index: entry.root_command_index,
            depth: entry.depth.saturating_add(1),
            candidate: RecursivePayloadCandidate {
                language,
                source: payload_source,
                origin: RecursivePayloadOrigin::ConfigDefinedTask {
                    config_path,
                    task_name: source.id.clone(),
                },
                input,
            },
            bindings,
            positional_args: positional,
            scope_entry_cwd: source.cwd.as_deref().map_or(
                caushell_runner::EffectiveCwd::Unknown,
                caushell_runner::EffectiveCwd::known,
            ),
            source_scopes: scopes.clone(),
        });
    }
    result
}
