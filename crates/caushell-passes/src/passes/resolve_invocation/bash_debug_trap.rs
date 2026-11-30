//! Analyze literal DEBUG callbacks that run in a bounded, independent Bash request.
use caushell_parse::{
    CommandFact, ParseStatus, ParsedCommandArtifact, RedirectionKind, ShellEvaluationKind,
    StatementTerminator, decode_static_shell_argument, parse_command, parse_command_substitutions,
    parse_process_substitutions,
};
use caushell_profile::{
    EffectKind, PayloadLanguage, PayloadSemantic, PayloadSource, ProfileRegistry,
    ProfileSourceKind, RecursivePayloadOrigin, ResidualKind, ResidualSurface,
    ResolveInvocationArtifactResult, SemanticType,
};
use caushell_runner::{
    ExecutionUnitOriginKind, ExecutionUnitResolveRecord, NestedPayloadParentRef,
    NestedPayloadRecord, NestedPayloadResolution, RunnerContext,
};
use caushell_types::{
    RuleAction, RuleId, SessionSummary, ShellKind, ShellRuntimeCapabilities, StateOperationDomain,
    StateOperationKind,
};
use std::{collections::BTreeSet, path::Path};

use super::ResolvedCommandSeed;

const FORM: &str = "possible_debug_handler_registration";
const HANDLER: &str = "handler";

pub(super) fn project_handler(
    registry: &ProfileRegistry,
    ctx: &RunnerContext,
    summary: &SessionSummary,
    parsed: &ParsedCommandArtifact,
    records: &mut [ResolvedCommandSeed],
) -> bool {
    let [registration, triggers @ ..] = parsed.commands.as_slice() else {
        return false;
    };
    if registration.command_name.as_deref() != Some("trap") || triggers.is_empty() {
        return false;
    }
    let request = ctx.request();
    let state = &request.shell_state_before;
    if !ctx.assumes_protected_defaults()
        || request.shell_kind != ShellKind::Bash
        || request.runtime.shell_runtime_capabilities != ShellRuntimeCapabilities::request_only()
        || state.execution_frame.is_some()
        || summary.last_sequence_no().is_some()
        || summary.shell_state_uncertainty().is_some()
        || !state.aliases.is_empty()
        || !state.functions.is_empty()
        || summary.alias_bindings().next().is_some()
        || summary.function_bindings().next().is_some()
        || state
            .environment
            .iter()
            .map(|entry| entry.name.as_str())
            .chain(state.variables.iter().map(|entry| entry.name.as_str()))
            .any(|name| {
                matches!(
                    name,
                    "BASH_ENV"
                        | "ENV"
                        | "SHELLOPTS"
                        | "BASHOPTS"
                        | "POSIXLY_CORRECT"
                        | "PATH"
                        | "BASH_CMDS"
                        | "BASH_COMPAT"
                ) || name.starts_with("BASH_FUNC_")
                    || name.starts_with("LD_")
                    || name.starts_with("DYLD_")
            })
        || ctx.policy().semantic_expansion.max_nested_parse_depth == 0
        || ctx.policy().rule_policy.action_for(RuleId::StateControl) == RuleAction::Deny
        || !straight_line(parsed)
        || !parsed.shell_evaluations.is_empty()
        || !parsed.redirections.is_empty()
        || !parse_command_substitutions(&parsed.raw_command, ShellKind::Bash)
            .is_ok_and(|substitutions| substitutions.is_empty())
    {
        return false;
    }
    let [owner, trigger_records @ ..] = records else {
        return false;
    };
    if owner.command_ref.command_index != 0
        || trigger_records.len() != triggers.len()
        || !trigger_records
            .iter()
            .zip(triggers)
            .all(|(record, command)| state_preserving(registry, command, &record.result))
    {
        return false;
    }
    let ResolveInvocationArtifactResult::Resolved(invocation) = &mut owner.result else {
        return false;
    };
    if invocation.normalized_command_name != "trap"
        || invocation.bound.form_id.as_str() != FORM
        || !built_in_profile(registry, "trap")
    {
        return false;
    }
    let [handler, event] = registration.tokens.as_slice() else {
        return false;
    };
    let static_token = |token: &caushell_parse::CommandToken| {
        (!token.runtime_data && token.implicit_input_source.is_none())
            .then(|| decode_static_shell_argument(&token.text, token.quoted, &token.node_kind))
            .flatten()
    };
    let Some(body) = static_token(handler) else {
        return false;
    };
    if static_token(event).as_deref() != Some("DEBUG")
        || !parse_command(&body, ShellKind::Bash).is_ok_and(|body| callback_scope(&body, true))
    {
        return false;
    }
    let Some(parameter) = invocation
        .bound
        .bound_parameters
        .iter_mut()
        .find(|parameter| parameter.name.as_str() == HANDLER)
    else {
        return false;
    };
    parameter.semantic = SemanticType::Payload(PayloadSemantic {
        language: PayloadLanguage::Bash,
        source: PayloadSource::InlineString,
        recursive: true,
    });
    true
}

pub(super) fn resolve_registration(
    registry: &ProfileRegistry,
    ctx: &RunnerContext,
    records: &mut [ExecutionUnitResolveRecord],
    payloads: &[NestedPayloadRecord],
) {
    let mut handlers = payloads.iter().filter(|payload| {
        payload.parent_ref == (NestedPayloadParentRef::RootCommand { command_index: 0 })
            && matches!(&payload.candidate.candidate.origin,
                RecursivePayloadOrigin::Parameter { slot } if slot.as_str() == HANDLER)
    });
    let Some(handler) = handlers.next() else {
        return;
    };
    let NestedPayloadResolution::Parsed { parsed, .. } = &handler.resolution else {
        return;
    };
    if handlers.next().is_some() {
        return;
    }
    let root = super::nested_payload_node_id(
        &ctx.request().session_id,
        ctx.request().sequence_no,
        handler.record_id.0,
    );
    let direct_children = records
        .iter()
        .filter(|record| record.parent_execution_node_id == root);
    if direct_children.clone().count() != parsed.commands.len() {
        return;
    }
    let mut subtree = BTreeSet::from([root]);
    // The execution frontier resolves a parent before admitting its children.
    for record in records.iter() {
        if subtree.contains(&record.parent_execution_node_id) {
            let Some(command) = record
                .parsed_scope
                .commands
                .get(record.command_ref.command_index)
            else {
                return;
            };
            if !matches!(
                record.origin_kind,
                ExecutionUnitOriginKind::NestedPayload
                    | ExecutionUnitOriginKind::CommandSubstitutionBody
            ) || !state_preserving(registry, command, &record.result)
            {
                return;
            }
            subtree.insert(record.source_node_id.clone());
        }
    }
    let Some(owner) = records.iter_mut().find(|record| {
        record.origin_kind == ExecutionUnitOriginKind::TopLevel
            && record.command_ref.command_index == 0
    }) else {
        return;
    };
    let ResolveInvocationArtifactResult::Resolved(invocation) = &mut owner.result else {
        return;
    };
    let bound = &mut invocation.bound;
    if invocation.normalized_command_name == "trap"
        && bound.form_id.as_str() == FORM
        && matches!(bound.effects.as_slice(), [effect] if effect.kind == EffectKind::StateOperation
            && effect.state_operation.is_some_and(|op| op.domain == StateOperationDomain::ShellTrap
                && op.operation == StateOperationKind::Control))
        && matches!(bound.residuals.as_slice(), [gap] if gap.kind == ResidualKind::UnboundControlSurface
            && gap.surface == ResidualSurface::Control && gap.slot.is_none())
    {
        // The callback's effects are represented by the nested execution units.
        bound.effects.clear();
        bound.residuals.clear();
        bound.operation_semantics_unresolved = false;
    }
}

fn straight_line(parsed: &ParsedCommandArtifact) -> bool {
    parsed.status == ParseStatus::Complete
        && parsed.declaration_commands.is_empty()
        && parsed.assignment_commands.is_empty()
        && parsed.for_loops.is_empty()
        && parsed.unset_commands.is_empty()
        && parsed.function_definitions.is_empty()
        && parsed.status_conditions.is_empty()
        && parsed.commands.iter().all(|command| {
            !command.command_name_runtime_data
                && !command.in_pipeline
                && command.pipeline_span.is_none()
                && command.terminator != Some(StatementTerminator::Background)
                && !command.guarded
                && !command.conditional_execution
                && command.shell_scope_span.is_none()
                && command.subshell_span.is_none()
                && command.control_flow_span.is_none()
                && command.prefix_assignments.is_empty()
        })
        && parse_process_substitutions(&parsed.raw_command, ShellKind::Bash)
            .is_ok_and(|substitutions| substitutions.is_empty())
}

fn callback_scope(parsed: &ParsedCommandArtifact, outer: bool) -> bool {
    !parsed.commands.is_empty()
        && straight_line(parsed)
        && parsed.shell_evaluations.iter().all(|site| {
            // In a fresh Bash with no startup code or intervening shell
            // mutations, simple parameter reads inside quoted arguments are
            // data. Arithmetic, indexing and assigning expansions stay out.
            matches!(site.kind, ShellEvaluationKind::ParameterReference { .. })
                && parsed
                    .commands
                    .iter()
                    .flat_map(|command| &command.tokens)
                    .any(|token| {
                        token.quoted
                            && token.node_kind == "string"
                            && token.span.start_byte <= site.input.span.start_byte
                            && site.input.span.end_byte <= token.span.end_byte
                    })
        })
        && parsed.redirections.iter().all(|redirect| {
            outer
                && redirect.kind == RedirectionKind::File
                && redirect.operator.as_deref() == Some(">>")
                && redirect
                    .file_descriptor
                    .as_deref()
                    .is_none_or(|fd| fd == "1")
                && redirect.parent_command_span.is_some()
                && redirect.target.as_ref().is_some_and(|target| {
                    !target.expansion_unresolved
                        && target.command_substitutions.is_empty()
                        && decode_static_shell_argument(
                            &target.text,
                            target.quoted,
                            &target.node_kind,
                        )
                        .is_some_and(|path| Path::new(&path).is_absolute())
                })
        })
        && parse_command_substitutions(&parsed.raw_command, ShellKind::Bash).is_ok_and(
            |substitutions| {
                substitutions.is_empty()
                    || outer
                        && substitutions.iter().all(|substitution| {
                            parse_command(&substitution.body_text, ShellKind::Bash)
                                .is_ok_and(|body| callback_scope(&body, false))
                        })
            },
        )
}

fn built_in_profile(registry: &ProfileRegistry, name: &str) -> bool {
    registry.lookup(name).profile.is_some_and(|profile| {
        profile.primary_name() == name && profile.trust.source == ProfileSourceKind::BuiltIn
    })
}

fn state_preserving(
    registry: &ProfileRegistry,
    command: &CommandFact,
    result: &ResolveInvocationArtifactResult,
) -> bool {
    let ResolveInvocationArtifactResult::Resolved(resolved) = result else {
        return false;
    };
    let bound = &resolved.bound;
    let name = &resolved.normalized_command_name;
    command.command_name.as_deref() == Some(name)
        && built_in_profile(registry, name)
        && !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && bound.configured_inputs.is_empty()
        && bound.configured_execution_sources.is_empty()
        && bound.argument_regions.is_empty()
        && bound.payload_projections.is_empty()
        && bound.effects.iter().all(|effect| {
            crate::passes::symbolic_native_inputs::read_effect(effect)
                || (effect.kind == EffectKind::StateOperation
                    && effect
                        .state_operation
                        .is_some_and(|op| op.operation == StateOperationKind::Inspect))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_callback_shell_source_is_separate_from_registration() {
        for body in [
            r#"echo "$BASH_COMMAND" >> /tmp/hook.log"#,
            r#"echo "$(date +%s) $BASH_COMMAND" >> /tmp/hook.log"#,
        ] {
            let source = format!("trap '{body}' DEBUG\necho fixture");
            let outer = parse_command(&source, ShellKind::Bash).unwrap();
            let inner = parse_command(body, ShellKind::Bash).unwrap();
            assert!(straight_line(&outer), "{outer:#?}");
            assert!(
                parse_command_substitutions(&outer.raw_command, ShellKind::Bash)
                    .is_ok_and(|substitutions| substitutions.is_empty()),
                "{outer:#?}"
            );
            assert!(callback_scope(&inner, true), "{inner:#?}");
        }
    }
}
