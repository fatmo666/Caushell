mod go;
mod javac;
mod rubocop;

use std::path::Path;

use caushell_profile::{
    ArgumentBindingSource, BoundParameter, BoundValue, CommandProfile, ConfiguredPathMissing,
    ConfiguredPathTarget, Effect, EffectKind, EffectTarget, EnvironmentValueRef,
    ExecutionEnvironment, InvocationRuntimeContext, NativeConfigurationSyntax, PathPurpose,
    PathRole, PathSemantic, ProfileRegistry, ProfileSourceKind, ProtectedAccountDefaults,
    ResidualKind, ResolveInvocationArtifactResult, SemanticType, SessionValue, SlotName,
    bind_invocation, project_invocation, select_invocation,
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
    program_scope_bindings, source_scope_observations, source_visible_file_content,
};
use crate::passes::configuration_policy::observe_stock_initialization;
use crate::passes::resolve_tool_configuration::runtime_token;
use crate::path::namespace::NamespaceResolver;
use crate::path::{expand_home_path_spelling, join_shell_path, normalize_shell_path};
use crate::support::StaticFileContent;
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
            | NativeConfigurationSyntax::CTest),
        ) => {
            resolve_project_configuration(
                syntax, profile, registry, session, request, entry, context, ctx,
            );
        }
        Some(NativeConfigurationSyntax::Go) => go::resolve(profile, entry),
        Some(NativeConfigurationSyntax::Javac) => {
            javac::resolve(profile, registry, session, request, entry, context, ctx);
        }
        Some(NativeConfigurationSyntax::Rubocop) => {
            rubocop::resolve(profile, registry, session, request, entry, context, ctx);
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
        let spelling = normalize_shell_path(path);
        let content = if spelling == target {
            (self.source_content)(&[target])
        } else if Path::new(path)
            .components()
            .any(|item| item == std::path::Component::ParentDir)
            && !matches!(
                self.namespace.resolve(&spelling, PathTargetAccess::Follow).0,
                SemanticResolution::Resolved { value } if value.concrete_path() == Some(target)
            )
        {
            // A physical parent lookup can select a different file than lexical normalization.
            match (self.source_content)(&[&spelling]) {
                StaticFileContent::Unobserved => (self.source_content)(&[target]),
                _ => StaticFileContent::Unknown,
            }
        } else {
            (self.source_content)(&[&spelling, target])
        };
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

    fn matches_text(&self, view: &dyn FilesystemView, check: impl FnOnce(&str) -> bool) -> bool {
        let cap = caushell_runner::MAX_FILE_CONTENT_BYTES;
        if let Some(text) = &self.known {
            return text.len() <= cap && check(text);
        }
        let read = view.read_file(&self.target, cap);
        read.complete_bytes(&self.target, cap)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .is_some_and(check)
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
    ctx: &RunnerContext,
) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    let form = resolved.bound.form_id.as_str();
    if matches!(
        (syntax, form),
        (NativeConfigurationSyntax::CTest, "information")
    ) || (syntax == NativeConfigurationSyntax::Bundler && form != "exec_child")
        || (syntax == NativeConfigurationSyntax::Rake && form != "project_tasks")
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
    let observations = source_scope_observations(
        registry,
        request,
        parsed,
        index,
        program_scope_bindings(entry),
    );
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
                &environment,
                cwd,
                &mut files,
                &mut resolved.bound,
            );
        }
        NativeConfigurationSyntax::CTest => {
            resolve_ctest_configuration(cwd, &mut files, &mut resolved.bound);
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
    environment: &ExecutionEnvironment<'_>,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut caushell_profile::BoundInvocation,
) {
    let pending = (|| {
        if !environment.scalar("MAVEN_ARGS").is_ok_and(|value| {
            value.is_none_or(|text| maven_switches(profile, text.split([' ', '\t', '\n'])))
        }) {
            return Some("Maven launcher arguments may supply unbound options");
        }
        if !environment
            .scalar("MAVEN_OPTS")
            .is_ok_and(|value| value.is_none_or(|text| jvm_memory_options(text, [' ', '\t'])))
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
                match files.find(path) {
                    Ok(None) => continue,
                    Ok(Some(file))
                        if file.matches_text(files.view, |text| {
                            if name == "jvm.config" {
                                jvm_memory_options(text, [' ', '\t', '\n', '\r'])
                            } else {
                                maven_switches(
                                    profile,
                                    text.lines()
                                        .filter(|line| !line.starts_with('#'))
                                        .flat_map(|line| line.split([' ', '\t'])),
                                )
                            }
                        }) =>
                    {
                        continue;
                    }
                    _ => {}
                }
                return Some("Maven launcher configuration may supply unbound options");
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
        None
    })();
    if let Some(reason) = pending {
        caushell_profile::mark_configuration_pending(bound, reason);
    }
}

fn maven_switches<'a>(profile: &CommandProfile, words: impl Iterator<Item = &'a str>) -> bool {
    let switches = profile
        .modifiers
        .iter()
        .find(|modifier| modifier.id.as_str() == "switches");
    words.filter(|word| !word.is_empty()).all(|word| {
        switches.is_some_and(|modifier| {
            modifier
                .matcher
                .flag_names()
                .iter()
                .any(|flag| flag.as_str() == word)
        })
    })
}

fn jvm_memory_options<const N: usize>(text: &str, separators: [char; N]) -> bool {
    text.split(separators.as_slice()).filter(|word| !word.is_empty()).all(|word| {
        ["-Xms", "-Xmx", "-Xmn", "-Xss"]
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
                Ok(Some(file)) => return file.matches_text(files.view, ctest_metadata_only),
                Err(()) => return false,
            }
        }
        true
    })();
    if !checked {
        caushell_profile::mark_configuration_pending(
            bound,
            "CTest configuration may override the build directory or report paths",
        );
    }
}

fn ctest_metadata_only(text: &str) -> bool {
    text.lines().all(|line| {
        let line = line.trim_ascii();
        !line.ends_with('\\')
            && (line.is_empty()
                || line.starts_with('#')
                || line.split_once(':').is_some_and(|(name, _)| matches!(name, "Site" | "BuildName")))
    })
}

fn rake_uses_default_file(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    options: &str,
) -> bool {
    let Ok(words) = ruby_shell_words(options) else {
        return false;
    };
    let mut command = command.clone();
    command.tokens = words
        .iter()
        .map(|word| runtime_token(word, &command.span))
        .collect();
    let invocation = project_invocation(&command, InvocationRuntimeContext::default());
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
