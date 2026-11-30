//! A literal remote program can close the remote state effect without
//! inheriting the client's pathname authority, bindings or executable inventory.
use caushell_parse::{
    CommandFact, CommandToken, ParseStatus, ParsedCommandArtifact, RedirectionKind,
    decode_static_shell_argument, parse_command,
};
use caushell_profile::{
    BoundArgumentMaterialization, BoundInvocation, BoundValue, EffectKind, ProfileRegistry,
    ProfileSourceKind, ResolveInvocationArtifactResult, SessionBindings,
    resolve_invocation_artifact_with_bindings,
};
use caushell_runner::{ExecutionUnitOriginKind, ExecutionUnitResolveRecord, RunnerContext};
use caushell_types::{
    Evidence, EvidenceKind, RuleAction, RuleId, SessionSummary, ShellKind,
    ShellRuntimeCapabilities, StateOperationDomain, StateOperationKind,
};

use crate::passes::configuration_policy;
use crate::path::namespace::NamespaceResolver;
use crate::support::ExecutionEnvironment;

const OPENSSH_VARIANT: &str = "openssh_9_2p1_debian";
const MAX_PROGRAM_BYTES: usize = 4096;
const MAX_COMMANDS: usize = 16;

pub(super) fn resolve(
    registry: &ProfileRegistry,
    ctx: &mut RunnerContext,
    summary: &SessionSummary,
    parsed: &ParsedCommandArtifact,
    records: &mut [ExecutionUnitResolveRecord],
) {
    let Some(command) = parsed.commands.first() else {
        return;
    };
    if command.command_name.as_deref() != Some("ssh")
        || !isolated_client(ctx, summary, parsed, command)
    {
        return;
    }
    if !registry.lookup("ssh").profile.is_some_and(|profile| {
        profile.primary_name() == "ssh" && profile.trust.source == ProfileSourceKind::BuiltIn
    }) {
        return;
    }
    let mut candidates = records.iter_mut().filter(|record| {
        record.origin_kind == ExecutionUnitOriginKind::TopLevel
            && record.command_ref.command_index == 0
            && record.parsed_scope == *parsed
    });
    let Some(record) = candidates.next() else {
        return;
    };
    if candidates.next().is_some() {
        return;
    }
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut record.result else {
        return;
    };
    let bound = &mut resolved.bound;
    if resolved.normalized_command_name != "ssh"
        || bound.form_id.as_str() != "remote_command"
        || bound.operation_semantics_unresolved
        || !bound.residuals.is_empty()
        || !bound.configured_inputs.is_empty()
        || !bound.configured_execution_sources.is_empty()
    {
        return;
    }
    let Some(program) = remote_program(bound, command) else {
        return;
    };
    let Some(remote_commands) = inspect_program(registry, &program) else {
        return;
    };
    let mut namespace = NamespaceResolver::new(ctx.filesystem_view());
    let environment =
        ExecutionEnvironment::for_command(&record.bindings, parsed, &record.command_ref);
    if configuration_policy::protected_account_defaults(
        ctx,
        &environment,
        &mut namespace,
        [(0, ".ssh/config")],
    )
    .is_none()
        || !configuration_policy::protected_configuration_locations(
            ctx,
            &mut namespace,
            ["/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d"],
        )
    {
        return;
    }
    let mut remote_state = bound.effects.iter_mut().filter_map(|effect| {
        effect.state_operation.as_mut().filter(|operation| {
            effect.kind == EffectKind::StateOperation
                && operation.domain == StateOperationDomain::RemoteAccess
        })
    });
    let Some(operation) = remote_state.next() else {
        return;
    };
    if operation.operation != StateOperationKind::Opaque || remote_state.next().is_some() {
        return;
    }
    operation.operation = StateOperationKind::Inspect;
    ctx.add_evidence(Evidence {
        rule_id: RuleId::StateOpaqueOperation,
        summary: "the literal SSH program has only closed remote inspection effects".into(),
        kind: EvidenceKind::StaticRemoteQuery {
            node_id: record.source_node_id.0.clone(),
            remote_commands,
        },
    });
}

fn isolated_client(
    ctx: &RunnerContext,
    summary: &SessionSummary,
    parsed: &ParsedCommandArtifact,
    command: &CommandFact,
) -> bool {
    let request = ctx.request();
    let state = &request.shell_state_before;
    ctx.assumes_protected_defaults()
        && ctx.protected_native_variants().get("ssh").is_some_and(|value| value == OPENSSH_VARIANT)
        && ctx.policy().rule_policy.action_for(RuleId::StateOpaqueOperation) != RuleAction::Deny
        && request.shell_kind == ShellKind::Bash
        && request.runtime.shell_runtime_capabilities == ShellRuntimeCapabilities::request_only()
        && request.sequence_no.0 == 1
        && summary.last_sequence_no().is_none()
        && summary.shell_state_uncertainty().is_none()
        && summary.alias_bindings().next().is_none()
        && summary.function_bindings().next().is_none()
        && state.execution_frame.is_none()
        && state.aliases.is_empty()
        && state.functions.is_empty()
        && state.environment.iter().map(|entry| entry.name.as_str())
            .chain(state.variables.iter().map(|entry| entry.name.as_str()))
            .all(|name| !matches!(name, "BASH_ENV" | "ENV" | "BASHOPTS" | "SHELLOPTS" | "PATH"
                | "BASH_CMDS" | "HOME" | "SSH_SK_PROVIDER" | "POSIXLY_CORRECT")
                && !name.starts_with("BASH_FUNC_") && !name.starts_with("LD_")
                && !name.starts_with("DYLD_"))
        && parsed.status == ParseStatus::Complete
        && parsed.declaration_commands.is_empty()
        && parsed.assignment_commands.is_empty()
        && parsed.function_definitions.is_empty()
        // The first command may be the left operand of a local &&/|| list.
        // That list does not change the bytes sent by this invocation.
        && direct_command(command)
        && parsed.raw_command.get(..command.span.start_byte).is_some_and(|prefix| prefix.trim().is_empty())
        // Descriptor reads may send local bytes to SSH independently of the
        // remote command. File output still goes through the normal path rules.
        && parsed.redirections.iter().all(|redirect| {
            redirect.kind == RedirectionKind::File
                && matches!(redirect.operator.as_deref(), Some(">" | ">>"))
                && matches!(redirect.file_descriptor.as_deref(), None | Some("1" | "2"))
                && redirect.parent_command_span.is_some()
                && redirect.target.as_ref().is_some_and(|target| {
                    !target.expansion_unresolved && target.command_substitutions.is_empty()
                })
        })
}

fn remote_program(bound: &BoundInvocation, command: &CommandFact) -> Option<String> {
    let tokens = command.tokens.as_slice();
    // Only the ordinary client entry and its background mode are covered.
    // Forwarding, config overrides, alternate destinations and other options
    // keep their original state approval.
    let tokens = if tokens.first().and_then(literal_token).as_deref() == Some("-f") {
        tokens.get(1..)?
    } else {
        tokens
    };
    let [host, arguments @ ..] = tokens else {
        return None;
    };
    let host_text = literal_token(host)?;
    let (user, hostname) = host_text
        .split_once('@')
        .map_or((None, host_text.as_str()), |(user, hostname)| {
            (Some(user), hostname)
        });
    if !hostname
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        || user.is_some_and(|name| {
            name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        || !literal_parameter(bound, "remote_host", std::slice::from_ref(host))
        || !literal_parameter(bound, "remote_command", arguments)
    {
        return None;
    }
    let argv = arguments
        .iter()
        .map(literal_token)
        .collect::<Option<Vec<_>>>()?;
    // OpenSSH sends one command string formed by joining argv with spaces.
    // Client shell quoting has already been removed at this point.
    let program = argv.join(" ");
    (!program.is_empty() && program.len() <= MAX_PROGRAM_BYTES && !program.contains('\0'))
        .then_some(program)
}

fn literal_parameter(bound: &BoundInvocation, slot: &str, tokens: &[CommandToken]) -> bool {
    bound.bound_parameters.iter().find(|parameter| parameter.name.as_str() == slot)
        .is_some_and(|param| !tokens.is_empty() && tokens.len() == param.values.len()
            && param.values.iter().zip(tokens).all(|(value, token)| {
                matches!(value, BoundValue::Argument { span, materialization: BoundArgumentMaterialization::Literal, .. }
                    if span == &token.span)
            }))
}

fn literal_token(token: &CommandToken) -> Option<String> {
    if token.runtime_data
        || token.implicit_input_source.is_some()
        || !token.command_substitutions.is_empty()
        || !matches!(
            token.node_kind.as_str(),
            "word" | "number" | "raw_string" | "string"
        )
        || !token.quoted && (token.text.starts_with('~') || token.text.contains(['{', '}']))
    {
        return None;
    }
    decode_static_shell_argument(&token.text, token.quoted, &token.node_kind)
}

fn direct_command(command: &CommandFact) -> bool {
    !command.command_name_runtime_data
        && !command.in_pipeline
        && command.shell_scope_span.is_none()
        && command.subshell_span.is_none()
        && command.control_flow_span.is_none()
        && command.prefix_assignments.is_empty()
}

fn inspect_program(registry: &ProfileRegistry, program: &str) -> Option<Vec<String>> {
    let remote = parse_command(program, ShellKind::Sh).ok()?;
    if remote.status != ParseStatus::Complete
        || remote.commands.is_empty()
        || remote.commands.len() > MAX_COMMANDS
        || !remote.declaration_commands.is_empty()
        || !remote.assignment_commands.is_empty()
        || !remote.function_definitions.is_empty()
        || !remote.for_loops.is_empty()
        || !remote.unset_commands.is_empty()
        || !remote.shell_evaluations.is_empty()
        || !remote.redirections.is_empty()
        || !remote.status_conditions.is_empty()
        || !caushell_parse::parse_command_substitutions(program, ShellKind::Sh)
            .is_ok_and(|substitutions| substitutions.is_empty())
        || !caushell_parse::parse_process_substitutions(program, ShellKind::Sh)
            .is_ok_and(|substitutions| substitutions.is_empty())
    {
        return None;
    }
    let bindings = SessionBindings::default();
    remote
        .commands
        .iter()
        .enumerate()
        .map(|(index, command)| {
            if !direct_command(command)
                || command.guarded
                || command.conditional_execution
                || command.terminator == Some(caushell_parse::StatementTerminator::Background)
            {
                return None;
            }
            let name = command.command_name.as_deref()?;
            let profile = registry.lookup(name).profile?;
            let args = command
                .tokens
                .iter()
                .map(literal_token)
                .collect::<Option<Vec<_>>>()?;
            if profile.primary_name() != name
                || profile.trust.source != ProfileSourceKind::BuiltIn
                || !profile.argument_files.is_empty()
                || !profile.environment_inputs.is_empty()
                || profile.option_environment.is_some()
                || !profile.implicit_config_files.is_empty()
                || profile.configuration_files.is_some()
                || profile.native_configuration.is_some()
                || profile.native_variable_writes.is_some()
            {
                return None;
            }
            let result = resolve_invocation_artifact_with_bindings(
                registry,
                command,
                super::runtime_context_for_parsed_command(&remote, index, command),
                &bindings,
            );
            let ResolveInvocationArtifactResult::Resolved(resolved) = result else {
                return None;
            };
            let bound = resolved.bound;
            // Admit reviewed portable forms. In particular the generic test
            // Profile does not model nonportable expression evaluation.
            let portable = match (name, bound.form_id.as_str()) {
                ("test", "evaluate_expression") => matches!(args.as_slice(), [flag, path]
                if matches!(flag.as_str(), "-b" | "-c" | "-d" | "-e" | "-f" | "-g" |
                    "-h" | "-L" | "-p" | "-r" | "-S" | "-s" | "-u" | "-w" | "-x")
                    && !path.is_empty()),
                ("ls", "list_paths")
                | ("ps", "list_processes")
                | ("echo", "emit_arguments")
                | ("sleep", "delay") => true,
                _ => false,
            };
            (portable
                && !bound.operation_semantics_unresolved
                && bound.residuals.is_empty()
                && bound.configured_inputs.is_empty()
                && bound.configured_execution_sources.is_empty()
                && bound.argument_regions.is_empty()
                && bound.payload_projections.is_empty()
                && bound
                    .effects
                    .iter()
                    .all(crate::passes::symbolic_native_inputs::read_effect))
            .then(|| name.to_owned())
        })
        .collect()
}
