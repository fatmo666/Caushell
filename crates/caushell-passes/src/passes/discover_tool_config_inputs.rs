use std::{cell::OnceCell, collections::BTreeSet, sync::Arc};

use caushell_parse::{ParseStatus, StatementTerminator};
use caushell_profile::{
    ArgumentFieldCount, BoundInvocation, CommandProfile, ConfiguredPathMissing,
    ConfiguredPathTarget, CucumberProfileArguments, Effect, EffectKind, EffectTarget,
    EnvironmentValueRef, ImplicitConfigFile, ImplicitConfigSource, InvocationRuntimeContext,
    NativeConfigurationSyntax, PathPurpose, PathRole, ProfileRegistry,
    ResolveInvocationArtifactResult, SessionValue, argument_structure, bind_invocation,
    materialize_command_name, parse_cucumber_default_profile, project_invocation,
    root_option_ownership, select_invocation,
};
use caushell_runner::{
    CwdPathContext, ExecutionAccountHome, RunnerContext, SessionTransformPass, SessionView,
};
use caushell_types::{
    Evidence, EvidenceKind, FilesystemEntry, PathTargetAccess, RuleId, SemanticResolution,
    ToolConfigInputEvidence, ToolConfigInputStatus,
};

use super::resolve_archive_members::{TarPlan, tar_plan};
use super::resolve_tool_configuration::runtime_token;
use crate::path::namespace::NamespaceResolver;
use crate::path::{collect_effect_mutation_targets, collect_redirection_path_facts};
use crate::support::ruby_shell_words::ruby_shell_words;
use crate::support::{ExecutionResolveRecordRef, graph_backed_execution_resolve_records};

pub struct DiscoverToolConfigInputsPass {
    registry: Arc<ProfileRegistry>,
}

impl DiscoverToolConfigInputsPass {
    pub fn new(registry: impl Into<Arc<ProfileRegistry>>) -> Self {
        Self {
            registry: registry.into(),
        }
    }
}

impl SessionTransformPass for DiscoverToolConfigInputsPass {
    fn name(&self) -> &'static str {
        "discover_tool_config_inputs"
    }

    fn run(&self, _session: SessionView<'_>, ctx: &mut RunnerContext) {
        let records = graph_backed_execution_resolve_records(ctx);
        if !records.iter().any(|record| {
            command_name(record.result()).is_some_and(|name| {
                self.registry
                    .lookup(name)
                    .profile
                    .is_some_and(|p| !p.implicit_config_files.is_empty())
            })
        }) {
            return;
        }
        let view = ctx.filesystem_view();
        let mut namespace = NamespaceResolver::new(view.clone());
        let account_home = OnceCell::new();
        let active_search = records.iter().any(|record| {
            command_name(record.result())
                .and_then(|name| self.registry.lookup(name).profile)
                .is_some_and(|profile| {
                    profile
                        .implicit_config_files
                        .iter()
                        .any(|input| !input.before_command_effects
                            && !disabled(input, *record))
                })
        });
        let writes = if active_search {
            possible_writes(ctx, &records, &mut namespace)
        } else {
            BTreeSet::new()
        };
        let mut discovered = Vec::new();
        for &record in &records {
            let Some(profile) =
                command_name(record.result()).and_then(|name| self.registry.lookup(name).profile)
            else {
                continue;
            };
            let Some(command) = record.command() else {
                continue;
            };
            let environment = record.environment();
            let before_effects_writes = OnceCell::new();
            for input in &profile.implicit_config_files {
                let cucumber =
                    profile.native_configuration == Some(NativeConfigurationSyntax::Cucumber);
                if disabled(input, record) || (cucumber && cucumber_skips_config(profile, record)) {
                    discovered.push(evidence(
                        record,
                        input,
                        0,
                        "first_argument",
                        None,
                        ToolConfigInputStatus::Disabled,
                        Vec::new(),
                        "tool options skip this configuration",
                    ));
                    continue;
                }
                let writes = if input.before_command_effects {
                    before_effects_writes.get_or_init(|| {
                        possible_writes_before_operation(
                            ctx,
                            &records,
                            &mut namespace,
                            record,
                            true,
                        )
                    })
                } else {
                    &writes
                };
                'sources: for (index, source) in input.sources.iter().enumerate() {
                    let (origin, directory, suffix, suppressed) = match source {
                        ImplicitConfigSource::EnvironmentDirectory {
                            name,
                            suffix,
                            unless_environment_set,
                            ..
                        } => {
                            let origin = format!("execution_environment:{name}");
                            let suppressed =
                                unless_environment_set.as_deref().is_some_and(|name| {
                                    scalar_environment(environment.value(name))
                                        .is_ok_and(|value| !value.is_empty())
                                });
                            (
                                origin,
                                scalar_environment(environment.value(name)).map(Some),
                                suffix,
                                suppressed,
                            )
                        }
                        ImplicitConfigSource::AccountHome { suffix } => (
                            "account_home".into(),
                            match account_home.get_or_init(|| view.execution_account_home()) {
                                ExecutionAccountHome::Present(home)
                                    if home.starts_with('/') && !home.contains('\0') =>
                                {
                                    Ok(Some(home.clone()))
                                }
                                ExecutionAccountHome::Absent => Ok(Some(String::new())),
                                _ => Err("account home is not observed"),
                            },
                            suffix,
                            false,
                        ),
                        ImplicitConfigSource::WorkingDirectory { suffix } => {
                            ("working_directory".into(), Ok(None), suffix, false)
                        }
                    };
                    if suppressed || matches!(&directory, Ok(Some(directory)) if directory.is_empty()) {
                        discovered.push(evidence(
                            record,
                            input,
                            index,
                            &origin,
                            None,
                            ToolConfigInputStatus::Absent,
                            Vec::new(),
                            "source is unset, empty or suppressed",
                        ));
                        continue;
                    }
                    let directory = match directory {
                        Ok(directory) => directory,
                        Err(detail) => {
                            discovered.push(evidence(
                                record,
                                input,
                                index,
                                &origin,
                                None,
                                ToolConfigInputStatus::Unknown,
                                Vec::new(),
                                detail,
                            ));
                            continue;
                        }
                    };
                    let spelling = directory.as_ref().map_or_else(
                        || suffix.clone(),
                        |directory| format!("{}/{}", directory.trim_end_matches('/'), suffix),
                    );
                    let request_cwd = &ctx.request().shell_state_before.cwd;
                    let paths = if spelling.starts_with('/') {
                        vec![Some(spelling)]
                    } else if directory.is_none() {
                        if record.static_input_cwd_unproven() {
                            vec![None]
                        } else {
                            record
                                .entry_cwd_cases(request_cwd)
                                .into_iter()
                                .map(|cwd| match cwd {
                                    CwdPathContext::Exact(path) => {
                                        Some(format!("{}/{spelling}", path.trim_end_matches('/')))
                                    }
                                    _ => None,
                                })
                                .collect()
                        }
                    } else {
                        record
                            .cwd_options(request_cwd)
                            .into_iter()
                            .map(|cwd| {
                                cwd.map(|cwd| format!("{}/{spelling}", cwd.trim_end_matches('/')))
                            })
                            .collect()
                    };
                    let one_path = paths.len() == 1;
                    for path in paths {
                        let Some(path) = path else {
                            discovered.push(evidence(
                                record,
                                input,
                                index,
                                &origin,
                                None,
                                ToolConfigInputStatus::Unknown,
                                Vec::new(),
                                "configuration working directory is not fully known",
                            ));
                            continue;
                        };
                        let (resolution, observations) =
                            namespace.resolve(&path, PathTargetAccess::Follow);
                        let concrete = match &resolution {
                            SemanticResolution::Resolved { value } => value.concrete_path(),
                            _ => None,
                        };
                        let changed = writes.contains(&None)
                            || writes.iter().flatten().any(|write| {
                                overlaps(write, &path)
                                    || concrete.is_some_and(|path| overlaps(write, path))
                                    || observations.iter().any(|observation| {
                                        ancestor_or_same(write, &observation.path)
                                    })
                            });
                        let (status, detail) = if changed {
                            (
                                ToolConfigInputStatus::Unknown,
                                "configuration namespace may be changed within this action"
                                    .to_owned(),
                            )
                        } else if let SemanticResolution::Unresolved { gap } = &resolution {
                            (ToolConfigInputStatus::Unknown, gap.detail.clone())
                        } else if observations.iter().any(|observation| {
                            matches!(observation.entry, FilesystemEntry::Missing)
                        }) {
                            (
                                ToolConfigInputStatus::Absent,
                                "configuration path is absent".to_owned(),
                            )
                        } else if cucumber
                            && concrete.is_some_and(|file| {
                                let cap = caushell_runner::MAX_FILE_CONTENT_BYTES;
                                let read = view.read_file(file, cap);
                                read.complete_bytes(file, cap).is_some_and(|bytes| {
                                    cucumber_config_has_only_data_options(profile, command, bytes)
                                })
                            })
                        {
                            (
                                ToolConfigInputStatus::Resolved,
                                "Cucumber profile options resolve to data-only arguments"
                                    .to_owned(),
                            )
                        } else {
                            (
                                ToolConfigInputStatus::Opaque,
                                "configuration may be loaded; contents are not understood"
                                    .to_owned(),
                            )
                        };
                        let resolved_path = concrete.map(str::to_owned);
                        let mut item = evidence(
                            record,
                            input,
                            index,
                            &origin,
                            Some(path),
                            status,
                            observations,
                            &detail,
                        );
                        item.resolved_path = resolved_path;
                        discovered.push(item);
                        if cucumber
                            && one_path
                            && matches!(
                                status,
                                ToolConfigInputStatus::Resolved | ToolConfigInputStatus::Opaque
                            )
                        {
                            break 'sources;
                        }
                    }
                }
            }
        }
        for item in discovered {
            if matches!(
                item.status,
                ToolConfigInputStatus::Unknown | ToolConfigInputStatus::Opaque
            ) {
                let node = caushell_graph::NodeId::new(&item.node_id);
                if let Some(result) = ctx.execution_result_mut(&node) {
                    if let Some(bound) = bound_mut(result) {
                        attach_input(bound, &item);
                    }
                }
            }
            ctx.add_evidence(Evidence {
                rule_id: RuleId::SelectionError,
                summary: format!("{} {}: {}", item.input_id, item.source, item.detail),
                kind: EvidenceKind::ToolConfigInput(item),
            });
        }
    }
}

fn cucumber_skips_config(profile: &CommandProfile, record: ExecutionResolveRecordRef<'_>) -> bool {
    let ResolveInvocationArtifactResult::Resolved(resolved) = record.result() else {
        return false;
    };
    resolved.bound.form_id.as_str() == "information"
        || root_option_ownership(profile, &resolved.materialized_projection.invocation).is_some_and(
            |options| {
                !options.ownership_unresolved
                    && options.error.is_none()
                    && options
                        .flags
                        .iter()
                        .any(|(_, flag)| matches!(flag.as_str(), "-P" | "--no-profile"))
            },
        )
}

fn cucumber_config_has_only_data_options(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    bytes: &[u8],
) -> bool {
    let words = match parse_cucumber_default_profile(bytes) {
        Some(CucumberProfileArguments::Argv(words)) => words,
        Some(CucumberProfileArguments::ShellWords(text)) => {
            let Ok(words) = ruby_shell_words(&text) else {
                return false;
            };
            words
        }
        None => return false,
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
    !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && bound.form_id.as_str() == "run_features"
        && bound
            .applied_modifiers
            .iter()
            .all(|id| matches!(id.as_str(), "switches" | "selection" | "formatter"))
        && bound.bound_parameters.iter().all(|parameter| {
            parameter.name.as_str() != "feature_paths" || parameter.values.is_empty()
        })
}

fn command_name(result: &ResolveInvocationArtifactResult) -> Option<&str> {
    match result {
        ResolveInvocationArtifactResult::Resolved(resolved) => {
            Some(&resolved.normalized_command_name)
        }
        ResolveInvocationArtifactResult::SelectionError {
            normalized_command_name,
            ..
        } => Some(normalized_command_name),
        _ => None,
    }
}

fn bound_mut(result: &mut ResolveInvocationArtifactResult) -> Option<&mut BoundInvocation> {
    match result {
        ResolveInvocationArtifactResult::Resolved(resolved) => Some(&mut resolved.bound),
        ResolveInvocationArtifactResult::SelectionError { partial_bound, .. } => {
            partial_bound.as_mut()
        }
        _ => None,
    }
}

fn disabled(input: &ImplicitConfigFile, record: ExecutionResolveRecordRef<'_>) -> bool {
    let ResolveInvocationArtifactResult::Resolved(resolved) = record.result() else {
        return false;
    };
    let Some(first) = resolved.materialized_projection.invocation.args.first() else {
        return false;
    };
    if argument_structure(first).fields != ArgumentFieldCount::ExactlyOne
        || first.implicit_input_source.is_some()
    {
        return false;
    }
    let value = if first.runtime_data {
        Some(first.text.clone())
    } else {
        materialize_command_name(&first.text, record.bindings())
    };
    value.is_some_and(|value| {
        let disable = &input.disabled_by_first_argument;
        disable.words.iter().any(|word| {
            if disable.case_insensitive_words {
                word.eq_ignore_ascii_case(&value)
            } else {
                word == &value
            }
        }) || disable
            .prefixes
            .iter()
            .any(|prefix| value.starts_with(prefix))
    })
}

fn scalar_environment(value: EnvironmentValueRef<'_>) -> Result<String, &'static str> {
    match value {
        EnvironmentValueRef::Absent => Ok(String::new()),
        EnvironmentValueRef::Present(
            SessionValue::ExactScalar(value) | SessionValue::RuntimeProduced { value, .. },
        ) if !value.contains('\0') => Ok(value.clone()),
        _ => Err("environment directory is not known"),
    }
}

fn evidence(
    record: ExecutionResolveRecordRef<'_>,
    input: &ImplicitConfigFile,
    index: usize,
    source: &str,
    path: Option<String>,
    status: ToolConfigInputStatus,
    observations: Vec<caushell_types::FilesystemObservation>,
    detail: &str,
) -> ToolConfigInputEvidence {
    ToolConfigInputEvidence {
        node_id: record.source_node_id().0.clone(),
        command: command_name(record.result()).unwrap_or_default().into(),
        input_id: input.id.clone(),
        source_index: index,
        source: source.into(),
        path,
        resolved_path: None,
        status,
        observations,
        detail: detail.into(),
    }
}

pub(super) fn attach_input(bound: &mut BoundInvocation, input: &ToolConfigInputEvidence) {
    let target = EffectTarget::ConfiguredPath(ConfiguredPathTarget {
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
        default_value: input.resolved_path.clone(),
        fallback_parent_slots: Vec::new(),
        fallback_parent_suffix: None,
        purpose: Some(PathPurpose::ToolConfig),
    });
    for kind in [EffectKind::ReadPath, EffectKind::LoadConfig] {
        let mut effect = Effect::new(kind);
        effect.target = target.clone();
        if !bound.effects.contains(&effect) {
            bound.effects.push(effect);
        }
    }
    caushell_profile::mark_configuration_pending(
        bound,
        format!(
            "implicit configuration {} from {} {:?}: {}",
            input.input_id, input.source, input.path, input.detail
        ),
    );
}

fn overlaps(left: &str, right: &str) -> bool {
    ancestor_or_same(left, right) || ancestor_or_same(right, left)
}

fn ancestor_or_same(parent: &str, path: &str) -> bool {
    parent == path
        || path
            .strip_prefix(parent.trim_end_matches('/'))
            .is_some_and(|tail| tail.starts_with('/'))
}

pub(super) fn possible_writes(
    ctx: &RunnerContext,
    records: &[ExecutionResolveRecordRef<'_>],
    namespace: &mut NamespaceResolver,
) -> BTreeSet<Option<String>> {
    possible_writes_with_redirections(ctx, records, namespace, true, None)
}

pub(super) fn possible_namespace_writes(
    ctx: &RunnerContext,
    records: &[ExecutionResolveRecordRef<'_>],
    namespace: &mut NamespaceResolver,
) -> BTreeSet<Option<String>> {
    possible_writes_with_redirections(ctx, records, namespace, false, None)
}

pub(super) fn possible_writes_before_operation(
    ctx: &RunnerContext,
    records: &[ExecutionResolveRecordRef<'_>],
    namespace: &mut NamespaceResolver,
    reader: ExecutionResolveRecordRef<'_>,
    redirections: bool,
) -> BTreeSet<Option<String>> {
    possible_writes_with_redirections(ctx, records, namespace, redirections, Some(reader))
}

fn possible_writes_with_redirections(
    ctx: &RunnerContext,
    records: &[ExecutionResolveRecordRef<'_>],
    namespace: &mut NamespaceResolver,
    redirections: bool,
    reader: Option<ExecutionResolveRecordRef<'_>>,
) -> BTreeSet<Option<String>> {
    let mut writes = BTreeSet::new();
    let reader = reader.and_then(|r| r.command().map(|command| (r, command)));
    for record in records {
        let after = reader
            .filter(|(r, _)| {
                r.parsed_scope().status == ParseStatus::Complete
                    && r.parsed_scope() == record.parsed_scope()
                    && r.variable_frame() == record.variable_frame()
            })
            .filter(|(_, command)| {
                (command.shell_scope_span.is_none()
                    && !command.in_pipeline
                    && command.terminator != Some(StatementTerminator::Background))
                    || record.command().is_some_and(|other| {
                        record.parsed_scope().success_required_before(command, other)
                    })
            })
            .map(|(_, command)| command.outer_loop_end.unwrap_or(command.span.end_byte));
        // Only a loop can bring this operation's own output back to its next read.
        let own_output = reader.is_some_and(|(r, command)| {
            command.outer_loop_end.is_none() && r.source_node_id() == record.source_node_id()
        });
        let mutates_before_read = !own_output
            && !after
                .zip(record.command())
                .is_some_and(|(end, command)| end <= command.span.start_byte);
        let destinations = OnceCell::new();
        for cwd in record.cwd_options(&ctx.request().shell_state_before.cwd) {
            let base = cwd.unwrap_or(&ctx.request().shell_state_before.cwd);
            let mut paths = if mutates_before_read {
                collect_effect_mutation_targets(*record, base, ctx.request().home.as_deref())
            } else {
                Vec::new()
            }
            .into_iter()
            .map(|target| (target.resolution, target.cwd_dependent))
            .collect::<Vec<_>>();
            // At config discovery the archive pass has not run yet.
            if paths.iter().any(|(path, _)| crate::support::unzip::unknown_members(path))
                && let Ok(TarPlan::Destinations(roots)) = destinations.get_or_init(|| {
                    tar_plan(*record, &ctx.request().shell_state_before.cwd)
                })
            {
                paths.retain(|(path, _)| !crate::support::unzip::unknown_members(path));
                paths.extend(roots.iter().map(|path| {
                    (caushell_types::PathResolution::Concrete { path: path.clone() }, false)
                }));
            }
            if redirections {
                paths.extend(
                    collect_redirection_path_facts(
                        record.parsed_scope(),
                        base,
                        ctx.request().home.as_deref(),
                        Some(record.bindings()),
                    )
                    .into_iter()
                    .filter(|target| {
                        target.role == PathRole::Write
                            && crate::support::redirection_parent_command_index(record.parsed_scope(), &target.fact)
                                .is_none_or(|owner| owner == record.command_index())
                            && !after.is_some_and(|end| {
                                let fact = &target.fact;
                                let opening = fact.opening_statement.as_ref().map(|command| &command.span);
                                let owner = opening
                                    .or(fact.parent_command_span.as_ref())
                                    .unwrap_or(&fact.top_level_span);
                                end <= owner.start_byte
                            })
                    })
                    .map(|target| (target.resolution, target.cwd_dependent)),
                );
            }
            for (resolution, cwd_dependent) in paths {
                let path = if cwd.is_none() && cwd_dependent {
                    None
                } else {
                    resolution.concrete_path()
                };
                writes.insert(path.map(str::to_owned));
                if let Some(path) = path {
                    let (resolution, _) = namespace.resolve(path, PathTargetAccess::Either);
                    match resolution {
                        SemanticResolution::Resolved {
                            value: caushell_types::PathResolution::BoundedPathSet { roots, may_escape: false },
                        } => writes.extend(roots.into_iter().map(Some)),
                        SemanticResolution::Resolved { value } => {
                            writes.insert(value.concrete_path().map(str::to_owned));
                        }
                        _ => { writes.insert(None); }
                    }
                }
                if writes.len() > 4096 {
                    return BTreeSet::from([None]);
                }
            }
        }
    }
    writes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ComputeEffectiveCwdPass, ParseCommandPass, ProjectTopLevelCommandsPass,
        ResolveInvocationPass,
    };
    use caushell_graph::SessionGraph;
    use caushell_runner::{FilesystemView, PassRunner};
    use caushell_types::*;
    use std::sync::Arc;

    struct Files;
    impl FilesystemView for Files {
        fn entry(&self, path: &str) -> FilesystemEntry {
            if path.ends_with("fixture.rc") {
                FilesystemEntry::File
            } else {
                FilesystemEntry::Directory
            }
        }
    }

    fn run(command: &str) -> RunnerContext {
        let profile = caushell_profile::load_command_profile_from_str(r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: fixture}
implicit_config_files:
  - id: startup
    disabled_by_first_argument: {words: [--clean]}
    sources: [{kind: environment_directory, name: FIXTURE_HOME, suffix: fixture.rc}]
forms:
  - id: run
    parameters: [{name: args, semantic: {kind: plain_value}, binding: {kind: remaining_args}, cardinality: optional_many}]
"#).unwrap();
        let registry = ProfileRegistry::from_profiles(vec![profile]).unwrap();
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(ResolveInvocationPass::new(registry.clone()));
        runner.register_session_transform_pass(ComputeEffectiveCwdPass);
        runner.register_session_transform_pass(DiscoverToolConfigInputsPass::new(registry));
        let mut ctx = RunnerContext::new(CheckRequest {
            session_id: SessionId::new("config-discovery"),
            sequence_no: CommandSequenceNo(1),
            command: command.into(),
            shell_state_before: ShellStateSnapshot::new("/workspace")
                .with_variable_knowledge(ShellStateKnowledge::Complete),
            shell_kind: ShellKind::Bash,
            home: Some("/home/test".into()),
            workspace_root: Some("/workspace".into()),
            runtime: RuntimeMetadata {
                runtime_name: "test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
            },
        });
        ctx.set_filesystem_view(Arc::new(Files));
        runner.run(
            SessionView::new(&SessionGraph::new(), &SessionSummary::default()),
            &mut ctx,
        );
        ctx
    }

    #[test]
    fn declarations_drive_effects_for_an_unrelated_tool() {
        let ctx = run("FIXTURE_HOME=/settings fixture arg");
        let record = &ctx.execution_unit_resolve_records()[0];
        let ResolveInvocationArtifactResult::Resolved(resolved) = &record.result else {
            panic!("{record:?}")
        };
        assert!(resolved.bound.operation_semantics_unresolved);
        assert!(resolved.bound.effects.iter().any(|effect| effect.kind == EffectKind::LoadConfig && matches!(&effect.target,
            EffectTarget::ConfiguredPath(target) if target.default_value.as_deref() == Some("/settings/fixture.rc") && target.purpose == Some(PathPurpose::ToolConfig))));
        assert!(ctx.execution_cwd_for_node(&record.source_node_id).is_some());
    }

    #[test]
    fn disable_and_unset_sources_do_not_add_effects() {
        for command in ["FIXTURE_HOME=/settings fixture --clean arg", "fixture arg"] {
            let ctx = run(command);
            let ResolveInvocationArtifactResult::Resolved(resolved) =
                &ctx.execution_unit_resolve_records()[0].result
            else {
                panic!("{ctx:?}")
            };
            assert!(!resolved.bound.operation_semantics_unresolved);
            assert!(resolved.bound.effects.is_empty());
        }
    }
}
