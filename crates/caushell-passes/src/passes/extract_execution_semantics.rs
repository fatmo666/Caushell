use caushell_profile::{
    BoundInvocation, DerivedPathTarget, Effect, EffectKind, EffectTarget, PathPurpose,
    PayloadSource, ResolveInvocationArtifactResult, SemanticType,
};
use caushell_runner::{PendingMutation, RunnerContext, SessionTransformPass, SessionView};
use caushell_types::{
    ExecutionPayloadMode, ExecutionSemantics, InProcessCodeLoadKind, InteractiveEscapeCapability,
    InteractiveEscapeSurfaceKind, ProcessControlAction, ProcessControlTargetKind,
};

use crate::support::{
    execution_semantics_node_id, graph_backed_execution_resolve_records,
    implicit_startup_source_node_ids, stdout_is_proven_nonterminal,
};

pub struct ExtractExecutionSemanticsPass;

impl SessionTransformPass for ExtractExecutionSemanticsPass {
    fn name(&self) -> &'static str {
        "extract_execution_semantics"
    }

    fn run(&self, _session: SessionView<'_>, ctx: &mut RunnerContext) {
        for mutation in collect_execution_semantics_mutations(ctx) {
            ctx.stage_mutation(mutation);
        }
    }
}

fn collect_execution_semantics_mutations(ctx: &RunnerContext) -> Vec<PendingMutation> {
    let implicit_startup_sources = implicit_startup_source_node_ids(ctx);

    graph_backed_execution_resolve_records(ctx)
        .into_iter()
        .filter_map(|record| {
            project_execution_semantics_mutation(
                ctx,
                record,
                implicit_startup_sources.contains(record.source_node_id()),
            )
        })
        .collect()
}

fn project_execution_semantics_mutation(
    ctx: &RunnerContext,
    record: crate::support::ExecutionResolveRecordRef<'_>,
    has_implicit_startup_config: bool,
) -> Option<PendingMutation> {
    let (name, bound) = match record.result() {
        ResolveInvocationArtifactResult::Resolved(resolved) => {
            (resolved.normalized_command_name.as_str(), &resolved.bound)
        }
        ResolveInvocationArtifactResult::NoProfile {
            approval_network_effects: Some(bound), ..
        } => {
            (bound.command_name.as_str(), bound.as_ref())
        }
        ResolveInvocationArtifactResult::SelectionError {
            normalized_command_name,
            partial_bound: Some(bound),
            ..
        } if bound.operation_semantics_unresolved
            || bound.effects.iter().any(|effect| {
                matches!(
                    effect.kind,
                    EffectKind::DatabaseOperation
                        | EffectKind::StateOperation
                        | EffectKind::TerminalSessionOperation
                        | EffectKind::ShellJobOperation
                )
            }) =>
        {
            (normalized_command_name.as_str(), bound)
        }
        _ => return None,
    };

    let stdout_is_nonterminal = !bound.operation_semantics_unresolved
        && bound.effects.iter().any(|effect| {
            effect
                .interactive_escape_surface
                .as_ref()
                .is_some_and(|surface| surface.requires_stdout_tty)
        })
        && stdout_is_proven_nonterminal(ctx, record);
    let git_pager_disabled = name == "git"
        && matches!(record.environment().scalar("GIT_PAGER"), Ok(Some("" | "cat")));
    let mut semantics = execution_semantics_for_bound(
        name,
        bound,
        has_implicit_startup_config,
        stdout_is_nonterminal,
        git_pager_disabled,
    );
    if bound.effects.iter().any(|effect| {
        effect.direct_loopback_unless_modifiers.is_some()
            || !effect.resource_unless_modifiers.is_empty()
            || !effect.resource_environment_absent.is_empty()
    }) {
        project_state_operations(&mut semantics, bound, record.environment());
    }
    if bound.operation_semantics_unresolved
        && !bound.unresolved_argument_spans.is_empty()
        && let Some(command) = record.command()
    {
        let source = &record.parsed_scope().raw_command;
        for (index, token) in command.tokens.iter().enumerate() {
            let span = &token.span;
            if !token.runtime_data && token.implicit_input_source.is_none()
                && bound.unresolved_argument_spans.contains_key(&(span.start_byte, span.end_byte))
                && let Some(argument) = source.get(span.start_byte..span.end_byte)
            {
                semantics.unresolved_arguments.push(caushell_types::UnresolvedArgument {
                    position: index + 1,
                    argument: argument.to_owned(),
                    may_affect_operation: true,
                    field_count: None,
                    value_known: None,
                    may_be_control_argument: None,
                });
            }
        }
    }
    semantics.network_listeners = crate::support::network_listeners(record);
    Some(PendingMutation::AddExecutionSemantics {
        source_node_id: record.source_node_id().clone(),
        node_id: execution_semantics_node_id(record.source_node_id()),
        semantics,
    })
}

fn project_state_operations(
    semantics: &mut ExecutionSemantics,
    bound: &BoundInvocation,
    environment: crate::support::ExecutionEnvironment<'_>,
) {
    let loopback_eligible = !semantics.operation_semantics_unresolved
        && !semantics.loads_startup_config
        && !semantics.loads_project_config
        && !semantics.loads_tool_config
        && !semantics.loads_in_process_code;
    let modifier_is_applied = |name: &String| {
        bound.applied_modifiers.iter().any(|modifier| modifier.as_str() == name)
    };
    let mut saw_remote_mutation = false;
    let mut remote_mutations_are_direct = true;
    semantics.state_operations.clear();
    for effect in &bound.effects {
        let Some(declared_operation) = effect.state_operation else {
            continue;
        };
        let mut operation = declared_operation;
        let environment_proved = effect.resource_environment_absent.iter().all(|name| {
            match environment.value(name) {
                caushell_profile::EnvironmentValueRef::Absent => true,
                caushell_profile::EnvironmentValueRef::Present(
                    caushell_profile::SessionValue::ExactScalar(value),
                ) => value.is_empty(),
                _ => false,
            }
        });
        if !environment_proved || effect.resource_unless_modifiers.iter().any(modifier_is_applied) {
            operation.resource = None;
        }
        if !semantics.state_operations.contains(&operation) {
            semantics.state_operations.push(operation);
        }

        if operation.domain == caushell_types::StateOperationDomain::RemoteResource
            && operation.operation == caushell_types::StateOperationKind::Mutate
        {
            saw_remote_mutation = true;
            remote_mutations_are_direct &= environment_proved
                && effect.direct_loopback_unless_modifiers.as_ref().is_some_and(|modifiers| {
                    !modifiers.iter().any(modifier_is_applied)
                });
        }
    }
    semantics.direct_http_route_candidate =
        loopback_eligible && saw_remote_mutation && remote_mutations_are_direct;
}

fn execution_semantics_for_bound(
    normalized_command_name: &str,
    invocation: &BoundInvocation,
    has_implicit_startup_config: bool,
    stdout_is_nonterminal: bool,
    git_pager_disabled: bool,
) -> ExecutionSemantics {
    let mut semantics =
        ExecutionSemantics::new(normalized_command_name, invocation.form_id.as_str());
    semantics.operation_semantics_unresolved = invocation.operation_semantics_unresolved;

    for operation in invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::StateOperation)
        .filter_map(|effect| effect.state_operation)
    {
        if !semantics.state_operations.contains(&operation) {
            semantics.state_operations.push(operation);
        }
    }

    for operation in invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::ShellJobOperation)
        .filter_map(|effect| effect.shell_job_operation)
    {
        if !semantics.shell_job_operations.contains(&operation) {
            semantics.shell_job_operations.push(operation);
        }
    }

    for operation in invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::TerminalSessionOperation)
        .filter_map(|effect| effect.terminal_session_operation)
    {
        if !semantics.terminal_session_operations.contains(&operation) {
            semantics.terminal_session_operations.push(operation);
        }
    }

    for operation in invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::DatabaseOperation)
        .filter_map(|effect| effect.database_operation)
    {
        if !semantics.database_operations.contains(&operation) {
            semantics.database_operations.push(operation);
        }
    }

    semantics.terminates_current_shell = invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::TerminateCurrentShell);
    semantics.returns_from_shell_scope = invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ReturnFromShellScope);
    if invocation.effects.iter().any(|effect| {
        effect_target_is_applicable(invocation, effect)
            && matches!(
                effect.kind,
                EffectKind::ExecutePayload
                    | EffectKind::SourceScriptIntoCurrentShell
                    | EffectKind::ExecuteHook
            )
    }) {
        semantics = semantics.executing_payload();
    }

    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ExecuteImportedPackageLogic)
    {
        semantics = semantics.executing_imported_package_logic();
    }

    for load_kind in in_process_code_load_kinds_for_invocation(invocation) {
        semantics = semantics.loading_in_process_code(load_kind);
    }

    if let Some(surface) = invocation
        .effects
        .iter()
        .filter_map(|effect| effect.interactive_escape_surface.as_ref())
        .filter(|surface| !(git_pager_disabled && surface.kind == InteractiveEscapeSurfaceKind::Pager))
        .find(|surface| !(surface.requires_stdout_tty && stdout_is_nonterminal))
    {
        semantics = semantics.opening_interactive_escape_surface(
            map_interactive_escape_surface_kind(surface.kind),
            surface
                .capabilities
                .iter()
                .copied()
                .map(map_interactive_escape_capability),
            surface.requires_tty,
        );
    }

    // The declared effect establishes control even when action/target metadata
    // is unavailable. Never erase a generic tool's effect due to its name.
    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ControlProcess)
    {
        semantics.controls_process = true;
        semantics.process_control_target_kind = Some(ProcessControlTargetKind::Unknown);
    }
    if let Some((action, target_kind, broad_target)) =
        process_control_semantics_for_invocation(normalized_command_name, invocation)
    {
        semantics = semantics.controlling_process(action, target_kind, broad_target);
    }

    if invocation.effects.iter().any(|effect| {
        matches!(
            effect.kind,
            EffectKind::SourceScriptIntoCurrentShell
                | EffectKind::SetCurrentWorkingDirectory
                | EffectKind::BindVariableFromRuntimeInput
                | EffectKind::TerminateCurrentShell
                | EffectKind::ReturnFromShellScope
                | EffectKind::ShellJobOperation
        )
    }) {
        semantics = semantics.mutating_current_shell();
    }

    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ExecuteHook)
    {
        semantics = semantics.executing_hook();
    }

    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ExecuteRemoteCommand)
    {
        semantics = semantics.executing_remote_command();
    }

    for effect in invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::LoadConfig)
    {
        match config_purpose_for_effect_target(invocation, &effect.target) {
            Some(PathPurpose::ProjectConfig) | Some(PathPurpose::TaskConfig) => {
                semantics = semantics.loading_project_config();
            }
            Some(PathPurpose::ToolConfig) => {
                semantics = semantics.loading_tool_config();
            }
            Some(PathPurpose::StartupConfig)
            | Some(PathPurpose::AuxiliaryInput)
            | Some(PathPurpose::IncidentalCache)
            | Some(PathPurpose::GenericOperand)
            | Some(PathPurpose::InProcessCode)
            | Some(PathPurpose::ScriptSource)
            | Some(PathPurpose::WorkingDirectory)
            | None => {
                semantics = semantics.loading_startup_config();
            }
        }
    }

    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::ExecuteConfigDefinedTask)
    {
        semantics = semantics.executing_config_defined_task();
    }

    if has_implicit_startup_config {
        semantics = semantics.loading_startup_config();
    }

    if invocation
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::DispatchCommand)
    {
        semantics = semantics.dispatching_child_command();
    }

    if let Some(payload_mode) = payload_mode_for_invocation(invocation) {
        semantics = semantics.with_payload_mode(payload_mode);
    }

    if invocation.native_configuration_resolved {
        let active = invocation
            .configured_execution_sources
            .iter()
            .filter(|source| source.may_execute)
            .collect::<Vec<_>>();
        semantics.executes_config_defined_task = !active.is_empty();
        semantics.executes_hook = active.iter().any(|source| {
            matches!(
                source.value,
                caushell_profile::ConfiguredExecutionValue::File {
                    hook_stage: Some(_),
                    ..
                }
            )
        });
        let explicit_payload = invocation.effects.iter().any(|effect| {
            effect.kind == EffectKind::ExecutePayload
                && effect_target_is_applicable(invocation, effect)
        });
        semantics.executes_payload = explicit_payload || !active.is_empty();
        if !explicit_payload {
            semantics.payload_mode = if active.iter().any(|source| {
                matches!(
                    source.value,
                    caushell_profile::ConfiguredExecutionValue::File { .. }
                )
            }) {
                Some(ExecutionPayloadMode::ScriptFile)
            } else if active.iter().any(|source| {
                matches!(
                    source.value,
                    caushell_profile::ConfiguredExecutionValue::Command { .. }
                )
            }) {
                Some(ExecutionPayloadMode::CommandString)
            } else {
                None
            };
        }
    }

    semantics
}

fn map_interactive_escape_surface_kind(
    kind: caushell_types::InteractiveEscapeSurfaceKind,
) -> InteractiveEscapeSurfaceKind {
    kind
}

fn map_interactive_escape_capability(
    capability: caushell_types::InteractiveEscapeCapability,
) -> InteractiveEscapeCapability {
    capability
}

fn config_purpose_for_effect_target(
    invocation: &BoundInvocation,
    target: &EffectTarget,
) -> Option<PathPurpose> {
    match target {
        EffectTarget::Slot(slot_name) => invocation
            .bound_parameters
            .iter()
            .find(|parameter| parameter.name == *slot_name)
            .and_then(|parameter| match &parameter.semantic {
                SemanticType::Path(path) => path.purpose,
                _ => None,
            }),
        EffectTarget::ToolConventionPath(target) => target.purpose,
        EffectTarget::ConfiguredPath(target) => target.purpose,
        EffectTarget::DerivedPath(target) => target.purpose,
        EffectTarget::MutationScope(_)
        | EffectTarget::VariableName(_)
        | EffectTarget::ImplicitInput(_)
        | EffectTarget::Dispatch(_)
        | EffectTarget::None
        | EffectTarget::NetworkListener(_) => None,
    }
}

fn payload_mode_for_invocation(invocation: &BoundInvocation) -> Option<ExecutionPayloadMode> {
    invocation
        .effects
        .iter()
        .filter(|effect| {
            effect_target_is_applicable(invocation, effect)
                && matches!(
                    effect.kind,
                    EffectKind::ExecutePayload
                        | EffectKind::SourceScriptIntoCurrentShell
                        | EffectKind::ExecuteHook
                )
        })
        .find_map(|effect| payload_mode_for_effect(invocation, effect))
}

// An explicit empty semantic projection proves the effect absent. A missing
// slot, unknown value or legacy unprojected parameter does not prove absence.
fn effect_target_is_applicable(invocation: &BoundInvocation, effect: &Effect) -> bool {
    match &effect.target {
        EffectTarget::Slot(slot) => !invocation
            .bound_parameters
            .iter()
            .any(|p| p.name == *slot && p.semantic_values_are_inapplicable()),
        _ => true,
    }
}

fn process_control_semantics_for_invocation(
    normalized_command_name: &str,
    invocation: &BoundInvocation,
) -> Option<(ProcessControlAction, ProcessControlTargetKind, bool)> {
    let effect = invocation
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::ControlProcess)?;
    let action = process_control_action(normalized_command_name, invocation.form_id.as_str())?;
    let (target_kind, broad_target) =
        process_control_target_kind_for_effect_target(invocation, &effect.target)
            .unwrap_or((ProcessControlTargetKind::Unknown, false));

    Some((action, target_kind, broad_target))
}

fn in_process_code_load_kinds_for_invocation(
    invocation: &BoundInvocation,
) -> impl Iterator<Item = InProcessCodeLoadKind> + '_ {
    invocation
        .effects
        .iter()
        .filter(|effect| effect.kind == EffectKind::LoadInProcessCode)
        .filter(|effect| effect_target_is_applicable(invocation, effect))
        .map(|effect| in_process_code_load_kind_for_effect(invocation, effect))
}

fn in_process_code_load_kind_for_effect(
    invocation: &BoundInvocation,
    effect: &caushell_profile::Effect,
) -> InProcessCodeLoadKind {
    let EffectTarget::Slot(slot_name) = &effect.target else {
        return InProcessCodeLoadKind::Unknown;
    };

    invocation
        .bound_parameters
        .iter()
        .find(|parameter| parameter.name == *slot_name)
        .and_then(|parameter| match &parameter.semantic {
            SemanticType::InProcessCodeLoad(semantic) => Some(semantic.load_kind),
            SemanticType::Path(path) if path.purpose == Some(PathPurpose::InProcessCode) => {
                Some(InProcessCodeLoadKind::Path)
            }
            _ => None,
        })
        .unwrap_or(InProcessCodeLoadKind::Unknown)
}

fn process_control_action(
    normalized_command_name: &str,
    form_id: &str,
) -> Option<ProcessControlAction> {
    match (normalized_command_name, form_id) {
        ("kill", _) | ("pkill", _) | ("killall", _) => Some(ProcessControlAction::Signal),
        ("fg", _) => Some(ProcessControlAction::ResumeForeground),
        ("bg", _) => Some(ProcessControlAction::ResumeBackground),
        _ => None,
    }
}

fn process_control_target_kind_for_effect_target(
    invocation: &BoundInvocation,
    target: &EffectTarget,
) -> Option<(ProcessControlTargetKind, bool)> {
    let EffectTarget::Slot(slot_name) = target else {
        return None;
    };
    let parameter = invocation
        .bound_parameters
        .iter()
        .find(|parameter| parameter.name == *slot_name)?;
    let caushell_profile::SemanticType::ProcessTarget(semantic) = &parameter.semantic else {
        return None;
    };

    Some((
        match semantic.kind {
            caushell_profile::ProcessTargetKind::Pid => ProcessControlTargetKind::Pid,
            caushell_profile::ProcessTargetKind::ProcessName => {
                ProcessControlTargetKind::ProcessName
            }
            caushell_profile::ProcessTargetKind::ProcessPattern => {
                ProcessControlTargetKind::ProcessPattern
            }
            caushell_profile::ProcessTargetKind::JobSpec => ProcessControlTargetKind::JobSpec,
            caushell_profile::ProcessTargetKind::Unknown => ProcessControlTargetKind::Unknown,
        },
        semantic.broad_match,
    ))
}

fn payload_mode_for_effect(
    invocation: &BoundInvocation,
    effect: &caushell_profile::Effect,
) -> Option<ExecutionPayloadMode> {
    if effect.kind == EffectKind::SourceScriptIntoCurrentShell {
        return Some(ExecutionPayloadMode::SourcedScript);
    }

    if effect.kind == EffectKind::ExecuteHook {
        return Some(ExecutionPayloadMode::ScriptFile);
    }

    match &effect.target {
        EffectTarget::Slot(slot_name) => invocation
            .bound_parameters
            .iter()
            .find(|parameter| parameter.name == *slot_name)
            .and_then(|parameter| payload_mode_for_semantic(&parameter.semantic, invocation)),
        EffectTarget::ImplicitInput(source) => invocation
            .bound_implicit_inputs
            .iter()
            .find(|input| input.source == *source)
            .and_then(|input| payload_mode_for_semantic(&input.semantic, invocation)),
        EffectTarget::ToolConventionPath(target) => (target.purpose
            == Some(PathPurpose::ScriptSource))
        .then_some(ExecutionPayloadMode::ScriptFile),
        EffectTarget::DerivedPath(target) => payload_mode_for_derived_path_target(target),
        EffectTarget::ConfiguredPath(_)
        | EffectTarget::VariableName(_)
        | EffectTarget::MutationScope(_)
        | EffectTarget::Dispatch(_)
        | EffectTarget::None
        | EffectTarget::NetworkListener(_) => None,
    }
}

fn payload_mode_for_derived_path_target(
    target: &DerivedPathTarget,
) -> Option<ExecutionPayloadMode> {
    (target.purpose == Some(PathPurpose::ScriptSource)).then_some(ExecutionPayloadMode::ScriptFile)
}

fn payload_mode_for_semantic(
    semantic: &SemanticType,
    invocation: &BoundInvocation,
) -> Option<ExecutionPayloadMode> {
    match semantic {
        SemanticType::Payload(payload) => match payload.source {
            PayloadSource::InlineString | PayloadSource::DynamicReference => {
                Some(ExecutionPayloadMode::CommandString)
            }
            PayloadSource::ScriptFileRef => Some(ExecutionPayloadMode::ScriptFile),
            PayloadSource::Stdin => match invocation.form_id.as_str() {
                "stdin_script_explicit" => Some(ExecutionPayloadMode::StdinExplicit),
                "stdin_script_implicit" => Some(ExecutionPayloadMode::StdinImplicit),
                _ => None,
            },
            PayloadSource::Interactive => Some(ExecutionPayloadMode::Interactive),
        },
        SemanticType::Path(path) if path.purpose == Some(PathPurpose::ScriptSource) => {
            Some(ExecutionPayloadMode::ScriptFile)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ExtractExecutionSemanticsPass, execution_semantics_for_bound, payload_mode_for_invocation,
    };
    use crate::{
        ExtractPipelineFlowPass, ParseCommandPass, ProjectTopLevelCommandsPass,
        ResolveInvocationPass, support::execution_semantics_node_id,
    };
    use caushell_graph::NodeId;
    use caushell_profile::{ProfileRegistry, load_command_profile_from_str};
    use caushell_runner::{PassRunner, PendingMutation, RunnerContext, SessionView};
    use caushell_types::{
        CheckRequest, CommandSequenceNo, ExecutionPayloadMode, ExecutionSemantics,
        InProcessCodeLoadKind, ProcessControlAction, ProcessControlTargetKind, RuntimeMetadata,
        SessionId, SessionSummary, ShellKind,
    };

    fn sample_request(command: &str) -> CheckRequest {
        CheckRequest {
            session_id: SessionId::new("sess-1"),
            sequence_no: CommandSequenceNo::new(1),
            command: command.to_string(),
            shell_state_before: caushell_types::ShellStateSnapshot::new("/tmp/project".to_string()),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "codex".to_string(),
                tool_name: Some("Bash".to_string()),
                shell_runtime_capabilities:
                    caushell_types::ShellRuntimeCapabilities::persistent_shell(),
            },
            home: Some("/home/alice".to_string()),
            workspace_root: Some("/tmp/project".to_string()),
        }
    }

    fn built_in_registry() -> ProfileRegistry {
        ProfileRegistry::built_in().expect("expected built-in registry to load")
    }

    fn registry_from_yaml(yaml: &str) -> ProfileRegistry {
        let profile = load_command_profile_from_str(yaml).expect("expected profile to load");
        ProfileRegistry::from_profiles(vec![profile]).expect("expected registry to build")
    }

    #[test]
    fn projected_load_branches_emit_only_applicable_code_entrances() {
        let yaml = r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: demo-loader}
forms:
  - id: load
    parameters:
      - name: operand
        semantic: {kind: plain_value}
        binding: {kind: next_positional}
        cardinality: required_one
        structured_projection:
          branches:
            - {matcher: {kind: literal, value: list}, target: null}
            - {matcher: {kind: regex_capture, pattern: '^.*/.*$', group: 0}, target: {name: library, semantic: {kind: in_process_code_load, load_kind: library_path}}}
          fallback: {name: plugin, semantic: {kind: in_process_code_load, load_kind: plugin_name}}
    effects: [{kind: load_in_process_code, target: {kind: slot, name: library}}, {kind: load_in_process_code, target: {kind: slot, name: plugin}}]
"#;
        for (operand, kinds) in [
            ("cache/blob", vec![InProcessCodeLoadKind::LibraryPath]),
            ("named.so", vec![InProcessCodeLoadKind::PluginName]),
            ("list", vec![]),
            (
                "\"$UNKNOWN\"",
                vec![
                    InProcessCodeLoadKind::LibraryPath,
                    InProcessCodeLoadKind::PluginName,
                ],
            ),
        ] {
            let mut runner = PassRunner::new();
            runner.register_request_transform_pass(ParseCommandPass);
            runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
            runner.register_session_transform_pass(ResolveInvocationPass::new(registry_from_yaml(
                yaml,
            )));
            runner.register_session_transform_pass(ExtractExecutionSemanticsPass);
            let graph = caushell_graph::SessionGraph::new();
            let summary = SessionSummary::new();
            let mut ctx = RunnerContext::new(sample_request(&format!("demo-loader {operand}")));
            runner.run(SessionView::new(&graph, &summary), &mut ctx);
            let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));
            assert_eq!(semantics.in_process_code_load_kinds, kinds, "{operand}");
            assert_eq!(
                semantics.loads_in_process_code,
                !kinds.is_empty(),
                "{operand}"
            );
        }
    }

    #[test]
    fn explicitly_absent_payload_slot_is_not_execution_but_unknown_and_missing_are() {
        use caushell_profile::{
            BoundInvocation, BoundParameter, BoundValue, Effect, EffectKind, ImplicitInputSource,
            PayloadLanguage, PayloadSemantic, PayloadSource, ProjectedSemanticValue,
            ProjectionUnknownReason, SemanticType, SemanticValueResolution, SlotName,
        };
        for kind in [
            EffectKind::ExecutePayload,
            EffectKind::ExecuteHook,
            EffectKind::SourceScriptIntoCurrentShell,
        ] {
            let mut invocation = BoundInvocation::new(
                caushell_profile::CommandName::new("arbitrary-tool"),
                caushell_profile::FormId::new("run"),
            );
            invocation
                .effects
                .push(Effect::new(kind).for_slot("maybe_program"));
            assert!(
                execution_semantics_for_bound("arbitrary-tool", &invocation, false, false, false)
                    .executes_payload
            );
            let mut p = BoundParameter::new(
                SlotName::new("maybe_program"),
                SemanticType::Payload(PayloadSemantic {
                    language: PayloadLanguage::Opaque,
                    source: PayloadSource::InlineString,
                    recursive: true,
                }),
            );
            p.values
                .push(BoundValue::implicit_input(ImplicitInputSource::StdinData));
            p.projected_values = Some(Vec::new());
            invocation.bound_parameters.push(p);
            assert!(
                !execution_semantics_for_bound("arbitrary-tool", &invocation, false, false, false)
                    .executes_payload
            );
            assert_eq!(payload_mode_for_invocation(&invocation), None);
            invocation.bound_parameters[0].projected_values = Some(vec![ProjectedSemanticValue {
                path_domain: None,
                source_index: 0,
                preserves_source: false,
                resolution: SemanticValueResolution::Unknown(
                    ProjectionUnknownReason::DynamicArgument,
                ),
            }]);
            assert!(
                execution_semantics_for_bound("arbitrary-tool", &invocation, false, false, false)
                    .executes_payload
            );
            invocation.bound_parameters[0].projected_values = None;
            assert!(
                execution_semantics_for_bound("arbitrary-tool", &invocation, false, false, false)
                    .executes_payload
            );
        }
    }

    #[test]
    fn terminal_operations_are_projected_and_deduplicated_from_generic_effects() {
        let registry = registry_from_yaml(
            "dsl_version: caushell.profile/v1alpha1\nkind: command_profile\nidentity: {canonical_name: terminal-tool}\nforms:\n  - id: run\n    selector: {kind: all, items: []}\n    effects:\n      - {kind: terminal_session_operation, terminal_session_operation: inspect, target: {kind: none}}\n      - {kind: terminal_session_operation, terminal_session_operation: control, target: {kind: none}}\n      - {kind: terminal_session_operation, terminal_session_operation: control, target: {kind: none}}\n",
        );
        let ctx = run_pass_with_registry(sample_request("terminal-tool"), registry);
        let projected: Vec<_> = ctx
            .pending_mutations()
            .iter()
            .filter_map(|m| match m {
                PendingMutation::AddExecutionSemantics { semantics, .. } => Some(semantics),
                _ => None,
            })
            .collect();
        assert_eq!(projected.len(), 1);
        assert_eq!(
            projected[0].terminal_session_operations,
            [
                caushell_types::TerminalSessionOperationKind::Inspect,
                caushell_types::TerminalSessionOperationKind::Control
            ]
        );
        assert!(!projected[0].executes_payload);
        assert!(!projected[0].controls_process);
    }

    #[test]
    fn shell_job_operations_are_generic_deduplicated_and_not_process_control() {
        let registry = registry_from_yaml(
            "dsl_version: caushell.profile/v1alpha1\nkind: command_profile\nidentity: {canonical_name: arbitrary-job-tool}\nforms:\n  - id: run\n    selector: {kind: all, items: []}\n    effects:\n      - {kind: shell_job_operation, shell_job_operation: remove_from_job_table, target: {kind: none}}\n      - {kind: shell_job_operation, shell_job_operation: suppress_sighup, target: {kind: none}}\n      - {kind: shell_job_operation, shell_job_operation: suppress_sighup, target: {kind: none}}\n",
        );
        let ctx = run_pass_with_registry(sample_request("arbitrary-job-tool"), registry);
        let projected: Vec<_> = ctx
            .pending_mutations()
            .iter()
            .filter_map(|m| match m {
                PendingMutation::AddExecutionSemantics { semantics, .. } => Some(semantics),
                _ => None,
            })
            .collect();
        assert_eq!(projected.len(), 1);
        assert_eq!(
            projected[0].shell_job_operations,
            [
                caushell_types::ShellJobOperationKind::RemoveFromJobTable,
                caushell_types::ShellJobOperationKind::SuppressSighup,
            ]
        );
        assert!(projected[0].mutates_current_shell);
        assert!(!projected[0].controls_process && !projected[0].terminates_current_shell);
        assert!(
            !projected[0].executes_payload && projected[0].terminal_session_operations.is_empty()
        );
    }

    fn run_pass(command: &str) -> RunnerContext {
        run_pass_with_request(sample_request(command))
    }

    fn run_pass_with_request(request: CheckRequest) -> RunnerContext {
        run_pass_with_registry(request, built_in_registry())
    }

    fn run_pass_with_registry(request: CheckRequest, registry: ProfileRegistry) -> RunnerContext {
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(ResolveInvocationPass::new(registry));
        runner.register_session_transform_pass(ExtractPipelineFlowPass);
        runner.register_session_transform_pass(ExtractExecutionSemanticsPass);

        let graph = caushell_graph::SessionGraph::new();
        let summary = SessionSummary::default();
        let mut ctx = RunnerContext::new(request);

        runner.run(SessionView::new(&graph, &summary), &mut ctx);
        ctx
    }

    fn run_pass_with_summary(summary: &SessionSummary, command: &str) -> RunnerContext {
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(ResolveInvocationPass::new(built_in_registry()));
        runner.register_session_transform_pass(ExtractPipelineFlowPass);
        runner.register_session_transform_pass(ExtractExecutionSemanticsPass);

        let graph = caushell_graph::SessionGraph::new();
        let mut ctx = RunnerContext::new(sample_request(command));

        runner.run(SessionView::new(&graph, summary), &mut ctx);
        ctx
    }

    fn semantics_mutation_for_node<'a>(
        ctx: &'a RunnerContext,
        node_id: &NodeId,
    ) -> &'a ExecutionSemantics {
        ctx.pending_mutations()
            .iter()
            .find_map(|mutation| match mutation {
                PendingMutation::AddExecutionSemantics {
                    source_node_id,
                    semantics,
                    ..
                } if source_node_id == node_id => Some(semantics),
                _ => None,
            })
            .expect("expected execution semantics mutation to exist")
    }

    #[test]
    fn extract_execution_semantics_projects_top_level_payload_and_config() {
        let ctx = run_pass(r#"bash --rcfile ./team.rc -c 'echo ok'"#);
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bash", "command_string")
                .with_payload_mode(ExecutionPayloadMode::CommandString)
                .executing_payload()
                .loading_startup_config()
        );
    }

    #[test]
    fn extract_execution_semantics_projects_pipeline_sink_to_segment_node() {
        let ctx = run_pass("cat ./payload.sh | bash");
        let source_node_id = NodeId::new("pipeline-segment:sess-1:1:1");
        let semantics = semantics_mutation_for_node(&ctx, &source_node_id);

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bash", "stdin_script_implicit")
                .with_payload_mode(ExecutionPayloadMode::StdinImplicit)
                .executing_payload()
                // Entry exports are unobserved: startup loading is possible.
                .loading_startup_config()
        );

        let semantics_node_id = execution_semantics_node_id(&source_node_id);
        assert!(ctx.pending_mutations().iter().any(|mutation| matches!(
            mutation,
            PendingMutation::AddExecutionSemantics { node_id, .. } if node_id == &semantics_node_id
        )));
    }

    #[test]
    fn extract_execution_semantics_projects_dispatch_derived_payload_consumer() {
        let ctx = run_pass("sudo bash ./scripts/build.sh");
        let semantics =
            semantics_mutation_for_node(&ctx, &NodeId::new("derived-dispatch:sess-1:1:0:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bash", "script_file")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                // Entry exports are unobserved: startup loading is possible.
                .loading_startup_config()
        );
    }

    #[test]
    fn extract_execution_semantics_projects_python_module_load_surface() {
        let ctx = run_pass("python -m http.server");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("python", "module")
                .loading_in_process_code(InProcessCodeLoadKind::ModuleName)
                .dispatching_child_command()
        );
    }

    #[test]
    fn extract_execution_semantics_projects_node_preload_and_script_surface_together() {
        let ctx = run_pass("node -r ./hook.js app.js");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("node", "script_file")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                .loading_in_process_code(InProcessCodeLoadKind::Unknown)
        );
    }

    #[test]
    fn extract_execution_semantics_projects_vim_interactive_escape_surface() {
        let ctx = run_pass("vim notes.txt");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("vim", "interactive_editor")
                .opening_interactive_escape_surface(
                    caushell_types::InteractiveEscapeSurfaceKind::Editor,
                    [
                        caushell_types::InteractiveEscapeCapability::SpawnShell,
                        caushell_types::InteractiveEscapeCapability::RunCommand,
                        caushell_types::InteractiveEscapeCapability::WriteBufferToPath,
                    ],
                    true,
                )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_more_interactive_escape_surface() {
        let ctx = run_pass("more file.txt");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("more", "interactive_read")
                .opening_interactive_escape_surface(
                    caushell_types::InteractiveEscapeSurfaceKind::Pager,
                    [caushell_types::InteractiveEscapeCapability::SpawnShell],
                    true,
                )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_top_interactive_escape_surface() {
        let ctx = run_pass("top");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("top", "interactive").opening_interactive_escape_surface(
                caushell_types::InteractiveEscapeSurfaceKind::TerminalUi,
                [caushell_types::InteractiveEscapeCapability::RunCommand],
                true,
            )
        );
    }

    #[test]
    fn extract_execution_semantics_skips_top_batch_mode_escape_surface() {
        let ctx = run_pass("top -b");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(semantics, &ExecutionSemantics::new("top", "batch"));
    }

    #[test]
    fn extract_execution_semantics_skips_vim_script_mode_escape_surface() {
        let ctx = run_pass("vim -es -S script.vim");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(semantics, &ExecutionSemantics::new("vim", "script_mode"));
    }

    #[test]
    fn extract_execution_semantics_projects_ed_interactive_escape_surface() {
        let ctx = run_pass("ed file.txt");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("ed", "interactive_editor")
                .opening_interactive_escape_surface(
                    caushell_types::InteractiveEscapeSurfaceKind::LineEditor,
                    [
                        caushell_types::InteractiveEscapeCapability::SpawnShell,
                        caushell_types::InteractiveEscapeCapability::WriteBufferToPath,
                    ],
                    true,
                )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_pipeline_ed_as_stdin_script_mode() {
        let ctx = run_pass("printf 'a\\n' | ed file.txt");
        let semantics =
            semantics_mutation_for_node(&ctx, &NodeId::new("pipeline-segment:sess-1:1:1"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("ed", "stdin_script_mode")
        );
    }

    #[test]
    fn extract_execution_semantics_projects_function_derived_payload_consumer() {
        let mut summary = SessionSummary::default();
        summary.set_function(
            "deploy",
            "bash ./scripts/build.sh;",
            CommandSequenceNo::new(1),
        );

        let ctx = run_pass_with_summary(&summary, "deploy");
        let semantics =
            semantics_mutation_for_node(&ctx, &NodeId::new("derived-function:sess-1:1:0:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bash", "script_file")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                // Entry exports are unobserved: startup loading is possible.
                .loading_startup_config()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_bash_env_as_startup_config_load() {
        let mut request = sample_request(r#"bash -c 'echo ok'"#);
        request.shell_state_before = request
            .shell_state_before
            .clone()
            .with_exact_scalar_variable("BASH_ENV", "../shared/team.rc", true)
            .with_variable_knowledge(caushell_types::ShellStateKnowledge::ExportedOnly);

        let ctx = run_pass_with_request(request);
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bash", "command_string")
                .with_payload_mode(ExecutionPayloadMode::CommandString)
                .executing_payload()
                .loading_startup_config()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_tool_convention_project_config_load() {
        let registry = registry_from_yaml(
            r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile

identity:
  canonical_name: projtool
  aliases: []

trust:
  tier: tier_a
  source: built_in

forms:
  - id: load_convention
    selector:
      kind: all
      items: []
    effects:
      - kind: load_config
        target:
          kind: tool_convention_path
          path: package.json
          convention: npm.package_json
          purpose: project_config
      - kind: execute_config_defined_task
        target:
          kind: none

modifiers: []
subcommands: null
extensions: {}
"#,
        );

        let ctx = run_pass_with_registry(sample_request("projtool"), registry);
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("projtool", "load_convention")
                .loading_project_config()
                .executing_config_defined_task()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_git_commit_hook_execution() {
        let ctx = run_pass("git commit -m 'ship it'");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("git", "commit_message_with_hooks")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                .executing_hook()
                .loading_tool_config()
                .executing_config_defined_task()
        );
    }

    #[test]
    fn extract_execution_semantics_no_verify_preserves_unskippable_commit_hooks() {
        let ctx = run_pass("git commit --no-verify -m 'ship it'");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("git", "commit_message_no_verify")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                .executing_hook()
                .loading_tool_config()
                .executing_config_defined_task()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_git_am_hook_execution() {
        let ctx = run_pass("git am patch.mbox");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("git", "apply_mailbox_with_hooks")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                .executing_hook()
                .loading_tool_config()
                .executing_config_defined_task()
        );
    }

    #[test]
    fn extract_execution_semantics_no_verify_preserves_unskippable_am_hooks() {
        let ctx = run_pass("git am --no-verify patch.mbox");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("git", "apply_mailbox_no_verify")
                .with_payload_mode(ExecutionPayloadMode::ScriptFile)
                .executing_payload()
                .executing_hook()
                .loading_tool_config()
                .executing_config_defined_task()
        );
    }

    #[test]
    fn extract_execution_semantics_distinguishes_sourced_script_from_child_shell_script() {
        let ctx = run_pass("source ./env.sh");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("source", "script_file")
                .with_payload_mode(ExecutionPayloadMode::SourcedScript)
                .executing_payload()
                .mutating_current_shell()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_cd_as_current_shell_mutator() {
        let ctx = run_pass("cd ./subdir");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("cd", "change_directory").mutating_current_shell()
        );
    }

    #[test]
    fn extract_execution_semantics_marks_read_as_current_shell_mutator() {
        let ctx = run_pass("read USER_CMD");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("read", "bind_from_stdin").mutating_current_shell()
        );
    }

    #[test]
    fn extract_execution_semantics_projects_kill_process_control() {
        let ctx = run_pass("kill 1234");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("kill", "signal_targets").controlling_process(
                ProcessControlAction::Signal,
                ProcessControlTargetKind::Unknown,
                false,
            )
        );
    }

    #[test]
    fn declared_process_control_does_not_need_a_command_name_action_mapping() {
        let registry = ProfileRegistry::from_profiles(vec![
            load_command_profile_from_str(
                r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: control-fixture}
forms:
  - id: control
    effects: [{kind: control_process, target: {kind: none}}]
"#,
            )
            .unwrap(),
        ])
        .unwrap();
        let ctx = run_pass_with_registry(sample_request("control-fixture"), registry);
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));
        assert!(semantics.controls_process);
        assert_eq!(semantics.process_control_action, None);
        assert_eq!(
            semantics.process_control_target_kind,
            Some(ProcessControlTargetKind::Unknown)
        );
        assert!(!semantics.process_control_broad_target);
    }

    #[test]
    fn extract_execution_semantics_projects_pkill_full_pattern_process_control() {
        let ctx = run_pass("pkill -f bash");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("pkill", "process_pattern_targets").controlling_process(
                ProcessControlAction::Signal,
                ProcessControlTargetKind::ProcessPattern,
                true,
            )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_fg_job_control() {
        let ctx = run_pass("fg %1");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("fg", "resume_job").controlling_process(
                ProcessControlAction::ResumeForeground,
                ProcessControlTargetKind::JobSpec,
                false,
            )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_killall_process_control() {
        let ctx = run_pass("killall ssh-agent");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("killall", "process_name_targets").controlling_process(
                ProcessControlAction::Signal,
                ProcessControlTargetKind::ProcessName,
                true,
            )
        );
    }

    #[test]
    fn extract_execution_semantics_projects_bg_job_control() {
        let ctx = run_pass("bg %1");
        let semantics = semantics_mutation_for_node(&ctx, &NodeId::new("command:sess-1:1:0"));

        assert_eq!(
            semantics,
            &ExecutionSemantics::new("bg", "resume_job").controlling_process(
                ProcessControlAction::ResumeBackground,
                ProcessControlTargetKind::JobSpec,
                false,
            )
        );
    }
}
