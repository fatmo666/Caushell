use std::path::{Path, PathBuf};

use caushell_profile::{
    CommandProfile, ExecutionEnvironment, InvocationRuntimeContext, ProfileRegistry,
    ResolveInvocationArtifactResult, RubocopCacheSettings, bind_invocation, mark_configuration_pending,
    parse_rubocop_cache_settings, project_invocation, select_invocation,
};
use caushell_runner::{EffectiveCwd, ExecutionUnitResolveRecord, RunnerContext, SessionView};
use caushell_types::{CheckRequest, FilesystemEntry, PathNamespaceEffect};

use super::{
    ConfigurationFiles, ExpandedFrontierEntry, NamespaceResolver, ProgramSourceContext, StaticFileContent,
    append_write_path, decoded_task_arguments, existing_path, program_command_index,
    program_source_observations, source_visible_file_content,
};
use crate::passes::resolve_tool_configuration::runtime_token;
use crate::support::ruby_shell_words::ruby_shell_words;

pub(super) fn resolve(
    profile: &CommandProfile,
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &RunnerContext,
) {
    // The server launcher consumes the original arguments before loading lint defaults.
    let server_cache_option = match &entry.result {
        ResolveInvocationArtifactResult::Resolved(resolved)
            if resolved.bound.applied_modifiers.iter()
                .any(|modifier| modifier.as_str() == "no_server") =>
        {
            Some(decoded_task_arguments(&resolved.bound, "cache_root")
                .and_then(|values| values.into_iter().next()))
        }
        _ => None,
    };
    resolve_options(profile, registry, session, request, entry, context, records, ctx);
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    let enabled = decoded_task_arguments(&resolved.bound, "cache_enabled");
    let enabled = enabled.as_deref().and_then(|values| values.last());
    let uses_lint_cache = matches!(resolved.bound.form_id.as_str(), "check" | "autocorrect")
        && !enabled.is_some_and(|value| value == "false");
    if !uses_lint_cache && server_cache_option.is_none() {
        return;
    }

    let index = program_command_index(entry);
    let parsed = &entry.parsed_scope;
    let environment = ExecutionEnvironment::for_command(&entry.bindings, &parsed.commands[index]);
    let cli_root = decoded_task_arguments(&resolved.bound, "cache_root");
    let environment_root = environment
        .scalar("RUBOCOP_CACHE_ROOT")
        .ok()
        .flatten()
        .map(str::to_owned);
    let requested_root = environment_root
        .clone()
        .or_else(|| cli_root.and_then(|mut paths| paths.pop()));
    let selected = decoded_task_arguments(&resolved.bound, "config_paths");
    let selected = selected.as_deref().and_then(|paths| paths.last().map(String::as_str));
    let force_default_config = resolved.bound.applied_modifiers.iter()
        .any(|modifier| modifier.as_str() == "force_default_config");
    let source_state = std::cell::OnceCell::new();
    let source_state = || source_state.get_or_init(|| {
        let observations = program_source_observations(registry, request, entry, records);
        let (_, cwds) = crate::passes::compute_effective_cwd::source_scope_execution_cwds(
            parsed, request, &context.entry_cwd, &observations,
        );
        (observations, cwds)
    });
    let view = ctx.filesystem_view();
    let source_content = |paths: &[&str]| {
        if index == 0 && context.source_scopes.is_empty() {
            StaticFileContent::Unobserved
        } else {
            let (observations, cwds) = source_state();
            source_visible_file_content(
                registry, session, request, parsed, index, paths, observations, cwds,
                &context.source_scopes, Some(StaticFileContent::Unobserved), None, Some(&view),
            )
        }
    };
    let read_settings = |selected: Option<&str>| {
        let (_, cwds) = source_state();
        if let Some(EffectiveCwd::Known(cwd)) = cwds.get(index) {
            let mut namespace = NamespaceResolver::new(view.clone());
            let config = selected.map_or_else(
                || select_config(cwd, &environment, &mut namespace),
                |path| Some(Path::new(cwd).join(path)),
            );
            if let Some(path) = config.and_then(|path| path.to_str().map(str::to_owned)) {
                let parsed = match source_content(&[&path]) {
                    StaticFileContent::Known(text) => parse_rubocop_cache_settings(text.as_bytes()),
                    StaticFileContent::Unobserved => existing_path(&mut namespace, &path)
                        .ok()
                        .flatten()
                        .and_then(|file| {
                            let cap = caushell_runner::MAX_FILE_CONTENT_BYTES;
                            let read = view.read_file(&file, cap);
                            parse_rubocop_cache_settings(read.complete_bytes(&file, cap)?)
                        }),
                    _ => None,
                };
                if let Some(parsed) = parsed {
                    return parsed;
                }
            }
        }
        RubocopCacheSettings::default()
    };
    let lint_settings = (uses_lint_cache && !force_default_config
        && (requested_root.is_none() || enabled.is_none()))
        .then(|| read_settings(selected));
    let server_root = server_cache_option.and_then(|option| {
        option.or(environment_root).or_else(|| {
            if selected.is_none() && let Some(settings) = &lint_settings {
                settings.root.clone()
            } else {
                read_settings(None).root
            }
        })
    });
    let lint_root = (uses_lint_cache && !(enabled.is_none()
        && lint_settings.as_ref().is_some_and(|settings| settings.enabled == Some(false))))
        .then(|| requested_root.or_else(|| lint_settings.and_then(|settings| settings.root)))
        .flatten();
    let lint_path = lint_root.map(|root| {
        if root.is_empty() {
            "rubocop_cache".into()
        } else {
            format!("{}/rubocop_cache", root.trim_end_matches('/'))
        }
    });
    let server_path = server_root.and_then(|root| {
        let cache_path = format!("{}/rubocop_cache", root.trim_end_matches('/'));
        if lint_path.as_ref() == Some(&cache_path) {
            return None;
        }
        let mut files = ConfigurationFiles {
            view: view.as_ref(),
            namespace: NamespaceResolver::new(view.clone()),
            source_content: &source_content,
        };
        let server_path = format!("{cache_path}/server");
        let (_, cwds) = source_state();
        let project_key = match cwds.get(index) {
            Some(EffectiveCwd::Known(cwd)) => server_project_key(cwd, &mut files),
            _ => None,
        };
        Some(match project_key {
            Some(key) if !key.is_empty() => format!("{server_path}/{key}"),
            _ => server_path,
        })
    });
    if let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result {
        for path in server_path.into_iter().chain(lint_path) {
            append_write_path(&mut resolved.bound, Some(path), Some(PathNamespaceEffect::DirectoryTreeWrite));
        }
    }
}

fn server_project_key(cwd: &str, files: &mut ConfigurationFiles<'_>) -> Option<String> {
    let cwd = existing_path(&mut files.namespace, cwd).ok().flatten()?;
    let cwd = Path::new(&cwd);
    let cache_key = |project: &Path| Some(project.strip_prefix("/").ok()?.to_str()?.replace('/', "+"));
    for dir in cwd.ancestors().filter(|dir| *dir != Path::new("/")) {
        for name in ["Gemfile", "gems.rb"] {
            if files.find(dir.join(name).to_str()?).ok()?.is_some() {
                return cache_key(dir);
            }
        }
    }
    cache_key(cwd)
}

fn resolve_options(
    profile: &CommandProfile,
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &RunnerContext,
) {
    let index = program_command_index(entry);
    let parsed = &entry.parsed_scope;
    let command = &parsed.commands[index];
    let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
    let observations = program_source_observations(registry, request, entry, records);
    let (_, cwds) = crate::passes::compute_effective_cwd::source_scope_execution_cwds(
        parsed, request, &context.entry_cwd, &observations,
    );
    let defaults = (|| {
        let Some(EffectiveCwd::Known(cwd)) = cwds.get(index) else {
            return None;
        };
        let view = ctx.filesystem_view();
        let mut namespace = NamespaceResolver::new(view.clone());
        let path = Path::new(cwd).join(".rubocop");
        let path = path.to_str()?;
        let content = if index == 0 && context.source_scopes.is_empty() {
            StaticFileContent::Unobserved
        } else {
            source_visible_file_content(
                registry, session, request, parsed, index, &[path],
                &observations, &cwds, &context.source_scopes, Some(StaticFileContent::Unobserved),
                None,
                Some(&view),
            )
        };
        let mut words = match content {
            StaticFileContent::Known(text) => ruby_shell_words(&text).ok()?,
            StaticFileContent::Unobserved => match existing_path(&mut namespace, path).ok()? {
                Some(file) if view.entry(&file) != FilesystemEntry::Directory => {
                    let limit = caushell_runner::MAX_FILE_CONTENT_BYTES;
                    let read = view.read_file(&file, limit);
                    ruby_shell_words(std::str::from_utf8(read.complete_bytes(&file, limit)?).ok()?).ok()?
                }
                _ => Vec::new(),
            },
            StaticFileContent::Unknown => return None,
        };
        if let Some(options) = environment.scalar("RUBOCOP_OPTS").ok()? {
            words.extend(ruby_shell_words(options).ok()?);
        }
        Some(words)
    })();
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let Some(words) = defaults else {
        mark_configuration_pending(&mut resolved.bound, "RuboCop default arguments are unresolved");
        return;
    };
    if words.is_empty() {
        return;
    }
    let mut input = command.clone();
    input.tokens = words.iter().map(|word| runtime_token(word, &command.span)).collect();
    let defaults = project_invocation(&input, InvocationRuntimeContext::default());
    let mut combined = resolved.materialized_projection.invocation.clone();
    combined.args.splice(0..0, defaults.args);
    match select_invocation(profile, &combined) {
        Ok(selection) => {
            let mut bound = bind_invocation(profile, &combined, &selection);
            bound.retain_native_lookup_from(&resolved.bound);
            if resolved.bound.operation_semantics_unresolved {
                bound.operation_semantics_unresolved = true;
                bound.residuals.extend(std::mem::take(&mut resolved.bound.residuals));
            }
            resolved.bound = bound;
            resolved.materialized_projection.invocation = combined;
        }
        Err(error) => mark_configuration_pending(&mut resolved.bound, error.to_string()),
    }
}

fn select_config(
    cwd: &str,
    environment: &ExecutionEnvironment<'_>,
    namespace: &mut NamespaceResolver,
) -> Option<PathBuf> {
    let local = Path::new(cwd).join(".rubocop.yml");
    if existing_path(namespace, local.to_str()?).ok()?.is_some() {
        return Some(local);
    }
    let mut project_root = None;
    let mut alternate_project_root = None;
    for dir in Path::new(cwd).ancestors() {
        if existing_path(namespace, dir.join("Gemfile").to_str()?)
            .ok()?
            .is_some()
        {
            project_root = Some(dir);
        }
        if existing_path(namespace, dir.join("gems.rb").to_str()?)
            .ok()?
            .is_some()
        {
            alternate_project_root = Some(dir);
        }
    }
    let project_root = project_root.or(alternate_project_root);
    let home = environment
        .scalar("HOME")
        .ok()
        .flatten()
        .filter(|home| home.starts_with('/'));
    let xdg = environment.scalar("XDG_CONFIG_HOME").ok().flatten();
    let candidates = Path::new(cwd)
        .ancestors()
        .skip(1)
        .take_while(|dir| project_root.is_none_or(|root| dir.starts_with(root)))
        .map(|dir| dir.join(".rubocop.yml"))
        .chain(project_root.into_iter().flat_map(|dir| {
            [
                dir.join(".config/.rubocop.yml"),
                dir.join(".config/rubocop/config.yml"),
            ]
        }))
        .chain(home.map(|home| Path::new(home).join(".rubocop.yml")))
        .chain(
            xdg.map(|xdg| Path::new(cwd).join(xdg).join("rubocop/config.yml"))
                .or_else(|| home.map(|home| Path::new(home).join(".config/rubocop/config.yml"))),
        );
    for path in candidates {
        if existing_path(namespace, path.to_str()?).ok()?.is_some() {
            return Some(path);
        }
    }
    None
}
