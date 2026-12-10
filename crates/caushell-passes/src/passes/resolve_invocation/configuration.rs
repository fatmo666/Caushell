mod go;
mod javac;
mod node_package;
mod phpunit;
mod rubocop;

use std::path::Path;

use caushell_profile::{
    ArgumentBindingSource, BoundParameter, BoundValue, CommandProfile, ConfiguredPathMissing,
    ConfiguredPathTarget, Effect, EffectKind, EffectTarget, EnvironmentValueRef,
    ExecutionEnvironment, InvocationRuntimeContext, NativeConfigurationSyntax, PathPurpose,
    PathRole, PathSemantic, ProfileRegistry, ProfileSourceKind, ProjectedInvocation,
    ProtectedAccountDefaults, ResidualKind, ResolveInvocationArtifactResult,
    ResolvedInvocationArtifact, SemanticType, SessionValue, SlotName, bind_invocation,
    project_invocation, root_option_ownership, select_invocation,
};
use caushell_runner::{
    EffectiveCwd, ExecutionUnitOriginKind, ExecutionUnitResolveRecord, FilesystemView,
    RunnerContext, SessionView,
};
use caushell_types::{
    CheckRequest, Evidence, EvidenceKind, FilesystemEntry, PathTargetAccess, RuleId,
    SemanticResolution, ShellKind,
};

use super::{
    ExpandedFrontierEntry, ProgramSourceContext, decoded_task_arguments, program_command_index,
    program_source_observations, source_visible_file_content,
};
use crate::passes::configuration_policy::observe_stock_initialization;
use crate::passes::resolve_tool_configuration::runtime_token;
use crate::path::namespace::NamespaceResolver;
use crate::path::{expand_home_path_spelling, join_shell_path, normalize_shell_path};
use crate::support::{StaticFileContent, static_file_content_for_resolved_path};
use crate::support::ruby_shell_words::ruby_shell_words;

/// Dispatch the native loader declared by the selected Profile.
pub(super) fn resolve_native_configuration(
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
    let Some(profile) = registry.lookup(&resolved.normalized_command_name).profile else {
        return;
    };
    match profile.native_configuration {
        Some(NativeConfigurationSyntax::Git) => {
            super::git::refresh(registry, session, request, entry, context, records, ctx);
        }
        Some(
            syntax @ (NativeConfigurationSyntax::Bundler
            | NativeConfigurationSyntax::Rake
            | NativeConfigurationSyntax::Maven
            | NativeConfigurationSyntax::Phpunit
            | NativeConfigurationSyntax::Yarn
            | NativeConfigurationSyntax::CTest),
        ) => {
            resolve_project_configuration(
                syntax, profile, registry, session, request, entry, context, records, ctx,
            );
        }
        Some(NativeConfigurationSyntax::Npx) => {
            if let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result {
                node_package::resolve_npx(registry, &mut resolved.bound);
            }
        }
        Some(NativeConfigurationSyntax::Go) => go::resolve(profile, entry),
        Some(NativeConfigurationSyntax::Javac) => {
            javac::resolve(profile, registry, session, request, entry, context, records, ctx);
        }
        Some(NativeConfigurationSyntax::Rubocop) => {
            rubocop::resolve(profile, registry, session, request, entry, context, records, ctx);
        }
        Some(NativeConfigurationSyntax::Cucumber) => resolve_cucumber_default(entry),
        _ => {}
    }
    if !profile.implicit_config_files.is_empty() {
        resolve_stock_initialization(profile, entry, ctx);
    }
}

fn resolve_cucumber_default(entry: &mut ExpandedFrontierEntry) {
    let index = program_command_index(entry);
    let command = &entry.parsed_scope.commands[index];
    let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let bound = &mut resolved.bound;
    if bound.form_id.as_str() != "run_features" {
        return;
    }
    let publish_disabled = environment.scalar("CUCUMBER_PUBLISH_TOKEN") == Ok(None)
        && environment
            .scalar("CUCUMBER_PUBLISH_ENABLED")
            .is_ok_and(|value| {
                value.is_none_or(|text| {
                    text.split('\n').any(|line| {
                        ["false", "no", "0"]
                            .iter()
                            .any(|value| line.eq_ignore_ascii_case(value))
                    })
                })
            });
    if !publish_disabled {
        caushell_profile::mark_configuration_pending(
            bound,
            "Cucumber report publication is enabled or unresolved",
        );
    }
    if bound.operation_semantics_unresolved
        || !decoded_task_arguments(bound, "feature_arguments").is_some_and(|args| args.is_empty())
    {
        return;
    }
    let path = SemanticType::Path(PathSemantic {
        role: PathRole::Read,
        purpose: Some(PathPurpose::InProcessCode),
    });
    let span = entry.parsed_scope.commands[index].span.clone();
    let value = BoundValue::argument("features", true, span, ArgumentBindingSource::RemainingArg);
    bound.bound_parameters.push(BoundParameter::new(SlotName::new("feature_paths"), path).with_value(value));
}

struct ConfigurationFiles<'a> {
    view: &'a dyn FilesystemView,
    namespace: NamespaceResolver,
    source_content: &'a dyn Fn(&[&str]) -> StaticFileContent,
}

struct ConfigurationFile {
    target: String,
    known: Option<String>,
}

impl ConfigurationFiles<'_> {
    fn find(&mut self, path: &str) -> Result<Option<ConfigurationFile>, ()> {
        let (resolution, observations) = self.namespace.resolve(path, PathTargetAccess::Follow);
        let SemanticResolution::Resolved { value } = resolution else {
            return Err(());
        };
        let target = value.concrete_path().ok_or(())?;
        let content = static_file_content_for_resolved_path(
            &mut self.namespace,
            path,
            target,
            self.source_content,
        );
        let known = match content {
            StaticFileContent::Known(text) => {
                let leaf = observations
                    .iter()
                    .find(|observation| observation.path == target);
                let regular_or_created = leaf.is_some_and(|observation| match observation.entry {
                    FilesystemEntry::Missing => true,
                    FilesystemEntry::File => self.view.is_regular_file(target),
                    _ => false,
                });
                if !regular_or_created
                    || observations.iter().any(|observation| {
                        observation.path != target && observation.entry == FilesystemEntry::Missing
                    })
                {
                    return Err(());
                }
                Some(text)
            }
            StaticFileContent::Unknown => return Err(()),
            StaticFileContent::Unobserved => {
                if observations
                    .iter()
                    .any(|item| item.entry == FilesystemEntry::Missing)
                {
                    return Ok(None);
                }
                None
            }
        };
        Ok(Some(ConfigurationFile {
            target: target.to_owned(),
            known,
        }))
    }
}

impl ConfigurationFile {
    fn is_regular(&self, view: &dyn FilesystemView) -> bool {
        self.known.is_some() || view.is_regular_file(&self.target)
    }

    fn with_text<T>(&self, view: &dyn FilesystemView, read: impl FnOnce(&str) -> T) -> Option<T> {
        let cap = caushell_runner::MAX_FILE_CONTENT_BYTES;
        if let Some(text) = &self.known {
            return (text.len() <= cap).then(|| read(text));
        }
        let file = view.read_file(&self.target, cap);
        file.complete_bytes(&self.target, cap)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .map(read)
    }
}

pub(super) fn project_config_content(
    ctx: &RunnerContext,
    path: &str,
    source_content: &dyn Fn(&[&str]) -> StaticFileContent,
) -> StaticFileContent {
    let view = ctx.filesystem_view();
    let mut files = ConfigurationFiles {
        namespace: NamespaceResolver::new(view.clone()),
        view: view.as_ref(),
        source_content,
    };
    match files.find(path) {
        Ok(Some(file)) if file.is_regular(files.view) => file
            .with_text(files.view, str::to_owned)
            .map_or(StaticFileContent::Unobserved, StaticFileContent::Known),
        Ok(_) => StaticFileContent::Unobserved,
        Err(()) => StaticFileContent::Unknown,
    }
}

fn resolve_project_configuration(
    syntax: NativeConfigurationSyntax,
    profile: &CommandProfile,
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &RunnerContext,
) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    let form = resolved.bound.form_id.as_str();
    if matches!(
        (syntax, form),
        (NativeConfigurationSyntax::CTest | NativeConfigurationSyntax::Phpunit, "information")
    ) || (syntax == NativeConfigurationSyntax::Bundler && form != "exec_child")
        || (syntax == NativeConfigurationSyntax::Rake && form != "project_tasks")
        || (syntax == NativeConfigurationSyntax::Yarn
            && node_package::yarn_binary(registry, &resolved.bound).is_none())
    {
        return;
    }
    let index = program_command_index(entry);
    let parsed = &entry.parsed_scope;
    let command = &parsed.commands[index];
    let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
    if syntax == NativeConfigurationSyntax::Rake
        && !environment.scalar("RAKEOPT").is_ok_and(|options| {
            options.is_none_or(|options| rake_uses_default_file(profile, command, options))
        })
    {
        return;
    }
    let observations = program_source_observations(registry, request, entry, records);
    let (_, cwds) = super::super::compute_effective_cwd::source_scope_execution_cwds(
        parsed,
        request,
        &context.entry_cwd,
        &observations,
    );
    let source_content = |paths: &[&str]| {
        if index == 0 && context.source_scopes.is_empty() {
            StaticFileContent::Unobserved
        } else {
            source_visible_file_content(
                registry,
                session,
                request,
                parsed,
                index,
                paths,
                &observations,
                &cwds,
                &context.source_scopes,
                Some(StaticFileContent::Unobserved),
            )
        }
    };
    let view = ctx.filesystem_view();
    let mut files = ConfigurationFiles {
        namespace: NamespaceResolver::new(view.clone()),
        view: view.as_ref(),
        source_content: &source_content,
    };
    let cwd = match cwds.get(index) {
        Some(EffectiveCwd::Known(cwd)) => Some(cwd.as_str()),
        _ => None,
    };
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    match syntax {
        NativeConfigurationSyntax::Maven => {
            resolve_maven_launcher_configuration(
                profile,
                command,
                &environment,
                cwd,
                &mut files,
                resolved,
            );
        }
        NativeConfigurationSyntax::CTest => {
            resolve_ctest_configuration(cwd, &mut files, &mut resolved.bound);
        }
        NativeConfigurationSyntax::Phpunit => phpunit::resolve(profile, cwd, &mut files, resolved),
        NativeConfigurationSyntax::Yarn => {
            node_package::resolve_yarn(registry, cwd, &mut files, &mut resolved.bound);
        }
        NativeConfigurationSyntax::Bundler | NativeConfigurationSyntax::Rake => {
            resolve_workspace_project_file(
                syntax,
                &environment,
                request.workspace_root.as_deref(),
                cwd,
                &mut files,
                &mut resolved.bound,
            );
        }
        _ => unreachable!(),
    }
}

fn resolve_maven_launcher_configuration(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    environment: &ExecutionEnvironment<'_>,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    resolved: &mut ResolvedInvocationArtifact,
) {
    let mut defaults = Vec::new();
    let pending = (|| {
        let Ok(maven_args) = environment.scalar("MAVEN_ARGS") else {
            return Some("Maven launcher arguments may supply unbound options");
        };
        // The launch script expands MAVEN_ARGS before passing argv to Maven.
        let maven_args = maven_args.unwrap_or_default();
        if maven_args.contains(['*', '?', '[', '\0']) {
            return Some("Maven launcher argument expansion is unresolved");
        }
        if !environment
            .scalar("MAVEN_OPTS")
            .is_ok_and(|value| value.is_none_or(|text| jvm_resource_options(text, [' ', '\t'])))
        {
            return Some("Maven JVM arguments may supply unbound options");
        }
        let Some(cwd) = cwd else {
            return Some("Maven launcher working directory is unknown");
        };
        let basedir = match environment.scalar("MAVEN_BASEDIR") {
            Ok(Some(path)) if !path.is_empty() => Some(Path::new(cwd).join(path)),
            Ok(_) => None,
            Err(_) => return Some("Maven launcher project directory is unknown"),
        };
        let candidates = basedir
            .as_deref()
            .map(|dir| vec![dir])
            .unwrap_or_else(|| Path::new(cwd).ancestors().collect());
        for directory in candidates {
            let directory = directory.join(".mvn");
            for name in ["jvm.config", "maven.config"] {
                let file = directory.join(name);
                let Some(path) = file.to_str() else {
                    return Some("Maven launcher configuration path is unknown");
                };
                let file = match files.find(path) {
                    Ok(None) => continue,
                    Ok(Some(file)) => file,
                    Err(()) => return Some("Maven launcher configuration path is unresolved"),
                };
                if name == "jvm.config" {
                    if file.with_text(files.view, |text| {
                        jvm_resource_options(text, [' ', '\t', '\n', '\r'])
                    }) != Some(true)
                    {
                        return Some("Maven JVM configuration may supply unbound options");
                    }
                } else {
                    let options = file
                        .with_text(files.view, |text| maven_file_options(profile, command, text))
                        .flatten();
                    let Some(options) = options else {
                        return Some("Maven launcher configuration may supply unbound options");
                    };
                    defaults.extend(options.args);
                }
            }
            let Some(path) = directory.to_str() else {
                return Some("Maven launcher configuration path is unknown");
            };
            match existing_path(&mut files.namespace, path) {
                Ok(Some(concrete)) if files.view.entry(&concrete) == FilesystemEntry::Directory => {
                    break;
                }
                Ok(_) => {}
                Err(()) => return Some("Maven launcher configuration directory is unresolved"),
            }
        }
        let launcher = configured_arguments(
            command,
            maven_args.split([' ', '\t', '\n']).filter(|word| !word.is_empty()),
        );
        defaults.extend(launcher.args);
        None
    })();
    if let Some(reason) = pending {
        caushell_profile::mark_configuration_pending(&mut resolved.bound, reason);
        return;
    }
    if defaults.is_empty() || resolved.bound.operation_semantics_unresolved {
        return;
    }
    let mut invocation = resolved.materialized_projection.invocation.clone();
    defaults.append(&mut invocation.args);
    invocation.args = defaults;
    let Ok(selection) = select_invocation(profile, &invocation) else {
        caushell_profile::mark_configuration_pending(
            &mut resolved.bound,
            "Maven effective options are unresolved",
        );
        return;
    };
    let mut bound = bind_invocation(profile, &invocation, &selection);
    bound.retain_native_lookup_from(&resolved.bound);
    resolved.bound = bound;
    resolved.materialized_projection.invocation = invocation;
}

fn maven_file_options(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    text: &str,
) -> Option<ProjectedInvocation> {
    let lines = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    maven_only_options(profile, configured_arguments(command, lines.clone())).or_else(|| {
        let words = lines.flat_map(str::split_ascii_whitespace);
        maven_only_options(profile, configured_arguments(command, words))
    })
}

fn maven_only_options(
    profile: &CommandProfile,
    mut invocation: ProjectedInvocation,
) -> Option<ProjectedInvocation> {
    let scope = root_option_ownership(profile, &invocation)?;
    if scope.ownership_unresolved
        || scope.error.is_some()
        || scope.positionals.is_some_and(|values| !values.is_empty())
        || scope
            .terminator
            .is_some_and(|index| index + 1 != invocation.args.len())
    {
        return None;
    }
    if let Some(terminator) = scope.terminator {
        invocation.args.truncate(terminator);
    }
    Some(invocation)
}

fn configured_arguments<'a>(
    command: &caushell_parse::CommandFact,
    words: impl Iterator<Item = &'a str>,
) -> ProjectedInvocation {
    let mut command = command.clone();
    command.tokens = words
        .map(|word| runtime_token(word, &command.span))
        .collect();
    project_invocation(&command, InvocationRuntimeContext::default())
}

fn jvm_resource_options<const N: usize>(text: &str, separators: [char; N]) -> bool {
    text.split(separators.as_slice()).filter(|word| !word.is_empty()).all(|word| {
        matches!(
            word.strip_prefix("-XX:+").or_else(|| word.strip_prefix("-XX:-")),
            Some(
                "UseSerialGC" | "UseParallelGC" | "UseParallelOldGC" | "UseParNewGC"
                    | "UseG1GC" | "UseZGC" | "UseShenandoahGC" | "UseEpsilonGC"
                    | "UseConcMarkSweepGC"
            )
        ) || ["-Xms", "-Xmx", "-Xmn", "-Xss"]
            .iter()
            .find_map(|prefix| word.strip_prefix(prefix))
            .is_some_and(|size| {
                let digits = size.trim_end_matches(['k', 'K', 'm', 'M', 'g', 'G']);
                size.len() - digits.len() <= 1
                    && !digits.is_empty()
                    && digits.bytes().all(|byte| byte.is_ascii_digit())
            })
    })
}

fn resolve_ctest_configuration(
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut caushell_profile::BoundInvocation,
) {
    let checked = (|| {
        let Some(cwd) = cwd else {
            return false;
        };
        let Some(arguments) = decoded_task_arguments(bound, "test_tree") else {
            return false;
        };
        let directory = Path::new(cwd).join(arguments.last().map_or(".", String::as_str));
        for name in ["CTestConfiguration.ini", "DartConfiguration.tcl"] {
            let file = directory.join(name);
            let Some(path) = file.to_str() else {
                return false;
            };
            match files.find(path) {
                Ok(None) => continue,
                Ok(Some(file)) => {
                    return file.with_text(files.view, ctest_uses_selected_directory) == Some(true)
                }
                Err(()) => return false,
            }
        }
        true
    })();
    if !checked {
        caushell_profile::mark_configuration_pending(
            bound,
            "CTest configuration may override the build directory",
        );
    }
}

fn ctest_uses_selected_directory(text: &str) -> bool {
    let mut logical_line = String::new();
    let mut uses_selected_directory = true;
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim_ascii();
        if let Some(prefix) = line.strip_suffix('\\') {
            logical_line.push_str(prefix);
            continue;
        }
        logical_line.push_str(line);
        if let Some(("BuildDirectory", value)) = logical_line.split_once(':') {
            uses_selected_directory = value.trim_ascii().is_empty();
        }
        logical_line.clear();
    }
    uses_selected_directory
}

fn rake_uses_default_file(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    options: &str,
) -> bool {
    let Ok(words) = ruby_shell_words(options) else {
        return false;
    };
    let invocation = configured_arguments(command, words.iter().map(String::as_str));
    let Ok(selection) = select_invocation(profile, &invocation) else {
        return false;
    };
    let bound = bind_invocation(profile, &invocation, &selection);
    bound.form_id.as_str() == "project_tasks" && !bound.operation_semantics_unresolved
}

fn resolve_workspace_project_file(
    syntax: NativeConfigurationSyntax,
    environment: &ExecutionEnvironment<'_>,
    root: Option<&str>,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut caushell_profile::BoundInvocation,
) {
    let bundle = syntax == NativeConfigurationSyntax::Bundler;
    let names: &[&str] = if bundle {
        &["gems.rb", "Gemfile"]
    } else {
        &["rakefile", "Rakefile", "rakefile.rb", "Rakefile.rb"]
    };
    let Some(root) = root else {
        return;
    };
    let arguments;
    let explicit = if bundle {
        let Some(values) = decoded_task_arguments(bound, "gemfile_argument") else {
            return;
        };
        arguments = values;
        match (arguments.last(), environment.scalar("BUNDLE_GEMFILE")) {
            (Some(path), _) => Some(path.as_str()),
            (None, Ok(path)) => path.filter(|path| !path.is_empty()),
            _ => return,
        }
    } else {
        None
    };
    let Ok(Some(root)) = existing_path(&mut files.namespace, root) else {
        return;
    };
    let path = if let Some(path) = explicit.filter(|path| path.starts_with('/')) {
        normalize_shell_path(path)
    } else {
        let Some(cwd) = cwd else {
            return;
        };
        let Ok(Some(cwd)) = existing_path(&mut files.namespace, cwd) else {
            return;
        };
        if let Some(path) = explicit {
            if path.is_empty() {
                return;
            }
            if path.starts_with('~') {
                let EnvironmentValueRef::Present(
                    SessionValue::ExactScalar(home)
                    | SessionValue::RuntimeProduced { value: home, .. },
                ) = environment.value("HOME")
                else {
                    return;
                };
                let Some(path) = expand_home_path_spelling(path, Some(home))
                    .filter(|path| path.starts_with('/'))
                else {
                    return;
                };
                normalize_shell_path(&path)
            } else {
                join_shell_path(&cwd, path)
            }
        } else {
            let candidates = Path::new(&cwd)
                .ancestors()
                .take_while(|directory| directory.starts_with(&root))
                .flat_map(|directory| names.iter().map(move |name| directory.join(name)));
            let mut selected = None;
            for candidate in candidates {
                let Some(spelling) = candidate.to_str() else {
                    return;
                };
                match files.find(spelling) {
                    Ok(Some(file)) if file.is_regular(files.view) => {
                        selected = Some(spelling.to_owned());
                        break;
                    }
                    Ok(None) => continue,
                    Err(()) => return,
                    Ok(Some(_)) => {}
                }
                if !bundle {
                    return;
                }
            }
            let Some(path) = selected else {
                return;
            };
            path
        }
    };
    let lockfile = bundle.then(|| match environment.scalar("BUNDLE_LOCKFILE") {
        Ok(Some(value)) if !value.is_empty() => Some(value.to_owned()),
        _ if environment.prefix_value("BUNDLE_LOCKFILE").is_some()
            && environment.scalar("BUNDLE_LOCKFILE").is_err() =>
        {
            None
        }
        _ if Path::new(&path)
            .file_name()
            .is_some_and(|name| name == "gems.rb") =>
        {
            Path::new(&path)
                .with_extension("locked")
                .to_str()
                .map(str::to_owned)
        }
        _ => Some(format!("{path}.lock")),
    });
    let in_workspace = existing_path(&mut files.namespace, &path)
        .ok()
        .flatten()
        .or_else(|| files.find(&path).ok().flatten().map(|file| file.target))
        .is_some_and(|target| Path::new(&target).starts_with(&root));
    bound.effects.retain_mut(|effect| {
        let EffectTarget::ConfiguredPath(target) = &mut effect.target else {
            return true;
        };
        if !matches!(
            effect.kind,
            EffectKind::LoadConfig | EffectKind::ExecutePayload
        ) || target.purpose != Some(PathPurpose::ScriptSource)
        {
            return true;
        }
        target.sources.clear();
        target.default_value = Some(path.clone());
        // LoadConfig with script_source already checks this file as an execution input.
        effect.kind != EffectKind::ExecutePayload || !in_workspace
    });
    if let Some(lockfile) = lockfile {
        append_write_path(bound, lockfile, None);
    }
}

fn append_write_path(
    bound: &mut caushell_profile::BoundInvocation,
    path: Option<String>,
    namespace_effect: Option<caushell_types::PathNamespaceEffect>,
) {
    let mut effect = Effect::new(EffectKind::WritePath);
    effect.target = EffectTarget::ConfiguredPath(ConfiguredPathTarget {
        sources: Vec::new(),
        only_when_sources_absent: false,
        environment: None,
        environment_fallbacks: Vec::new(),
        require_stable_home_for_fallback: false,
        shell_variable: None,
        relative_to: None,
        unresolved_relative_base: false,
        expand_environment: false,
        expand_user: false,
        missing: ConfiguredPathMissing::Unknown,
        default_value: path,
        fallback_parent_slots: Vec::new(),
        fallback_parent_suffix: None,
        purpose: Some(PathPurpose::GenericOperand),
    });
    effect.namespace_effect = namespace_effect;
    bound.effects.push(effect);
}

fn existing_path(namespace: &mut NamespaceResolver, path: &str) -> Result<Option<String>, ()> {
    let (resolution, observations) = namespace.resolve(path, PathTargetAccess::Follow);
    let SemanticResolution::Resolved { value } = resolution else {
        return Err(());
    };
    if observations
        .iter()
        .any(|item| item.entry == FilesystemEntry::Missing)
    {
        return Ok(None);
    }
    value.concrete_path().map(str::to_owned).map(Some).ok_or(())
}

/// Close a reviewed stock initializer only after observing its selected
/// location. Other bound effects, including shell redirections, are independent.
fn resolve_stock_initialization(
    profile: &CommandProfile,
    entry: &mut ExpandedFrontierEntry,
    ctx: &mut RunnerContext,
) {
    if entry.origin_kind != ExecutionUnitOriginKind::TopLevel || entry.shell_kind != ShellKind::Bash
    {
        return;
    }
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let bound = &mut resolved.bound;
    if profile.trust.source != ProfileSourceKind::BuiltIn
        || !bound.operation_semantics_unresolved
        || !bound.applied_modifiers.is_empty()
    {
        return;
    }
    let Some(command) = entry
        .parsed_scope
        .commands
        .get(entry.command_ref.command_index)
    else {
        return;
    };
    let [argument] = resolved.materialized_projection.invocation.args.as_slice() else {
        return;
    };
    if command.command_name.as_deref() != Some(resolved.normalized_command_name.as_str())
        || command.command_name_runtime_data
        || !command.prefix_assignments.is_empty()
        || argument.runtime_data
    {
        return;
    }

    for input in &profile.implicit_config_files {
        let Some(ProtectedAccountDefaults::StockInitialization {
            form,
            sole_argument,
            config_slot,
        }) = &input.protected_account_defaults
        else {
            continue;
        };
        if bound.form_id.as_str() != form || !sole_argument.contains(&argument.text) {
            continue;
        }
        let declared_gap =
            format!("form {form} declares unresolved tool-owned operation semantics");
        if !matches!(bound.residuals.as_slice(), [residual]
            if residual.kind == ResidualKind::UnboundControlSurface && residual.reason == declared_gap)
        {
            continue;
        }
        let default_config_effect = |effect: &Effect| {
            matches!(effect.kind, EffectKind::LoadConfig | EffectKind::WritePath)
                && matches!(&effect.target, EffectTarget::ConfiguredPath(path)
                    if matches!(path.sources.as_slice(), [source] if source.slot.as_str() == config_slot))
        };
        if ![EffectKind::LoadConfig, EffectKind::WritePath]
            .iter()
            .all(|kind| {
                bound
                    .effects
                    .iter()
                    .any(|effect| &effect.kind == kind && default_config_effect(effect))
            })
        {
            continue;
        }
        let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
        let Some(proof) = observe_stock_initialization(
            ctx,
            &environment,
            &input.sources,
            &entry.source_node_id.0,
            profile.primary_name(),
            &input.id,
        ) else {
            continue;
        };
        bound.residuals.clear();
        bound.operation_semantics_unresolved = false;
        bound
            .effects
            .retain(|effect| !default_config_effect(effect));
        ctx.add_evidence(Evidence {
            rule_id: RuleId::SelectionError,
            summary: proof.detail.clone(),
            kind: EvidenceKind::ToolConfigInput(proof),
        });
        break;
    }
}
