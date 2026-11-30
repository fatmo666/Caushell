//! Capture the effects of a substitution in the executable word before
//! deciding whether expansion leaves an external invocation.
use super::super::symbolic_native_inputs::read_effect;
use caushell_parse::{
    CommandFact, CommandSubstitutionFact, ParseStatus, ParsedCommandArtifact, RedirectionKind,
    ShellEvaluationKind, StatementTerminator, parse_command_substitutions,
};
use caushell_profile::{ProfileRegistry, ProfileSourceKind, ResolveInvocationArtifactResult};
use caushell_runner::{
    ExecutionUnitOriginKind, ExecutionUnitOriginLocator, ExecutionUnitResolveRecord, RunnerContext,
};
use caushell_types::{
    Evidence, EvidenceKind, RuleId, SessionSummary, ShellKind, ShellRuntimeCapabilities,
};

pub(super) fn substitutions(
    command: &CommandFact,
    shell: ShellKind,
) -> Vec<CommandSubstitutionFact> {
    let Some(word) = command.command_name.as_deref().filter(|word| {
        !command.command_name_runtime_data && (word.contains("$(") || word.contains('`'))
    }) else {
        return Vec::new();
    };
    let Ok(mut facts) = parse_command_substitutions(word, shell) else {
        return Vec::new();
    };
    // The expansion frontier visits each child's own words. Only immediate
    // substitutions belong to the executable word at this boundary.
    let mut previous_end = 0;
    facts.retain(|fact| {
        if fact.span.start_byte < previous_end {
            return false;
        }
        previous_end = fact.span.end_byte;
        true
    });
    facts
}

pub(super) fn record_status_only(
    registry: &ProfileRegistry,
    ctx: &mut RunnerContext,
    summary: &SessionSummary,
    parsed: &ParsedCommandArtifact,
    records: &[ExecutionUnitResolveRecord],
) {
    let request = ctx.request();
    let state = &request.shell_state_before;
    if !parsed.raw_command.contains("$(")
        || !ctx.assumes_protected_defaults()
        || request.shell_kind != ShellKind::Bash
        || request.sequence_no.0 != 1
        || request.runtime.shell_runtime_capabilities != ShellRuntimeCapabilities::request_only()
        || state.execution_frame.is_some()
        || !state.aliases.is_empty()
        || !state.functions.is_empty()
        || !state.environment.is_empty()
        || !state.variables.is_empty()
        || summary.last_sequence_no().is_some()
        || summary.shell_state_uncertainty().is_some()
        || summary.alias_bindings().next().is_some()
        || summary.function_bindings().next().is_some()
        || !scope_without_shell_mutations(parsed)
        || !parsed.redirections.is_empty()
    {
        return;
    }

    let roots = records.iter().filter(|record| {
        record.origin_kind == ExecutionUnitOriginKind::TopLevel && record.parsed_scope == *parsed
    });
    let mut proven = Vec::new();
    for root in roots {
        let command = &parsed.commands[root.command_ref.command_index];
        if status_only(registry, root, command, records) {
            proven.push(&root.source_node_id);
        } else if !read_only(registry, root) {
            // Retain the outer command check if another action in this
            // request can change shell state or the descriptor routes.
            return;
        }
    }
    for node in proven {
        ctx.add_evidence(Evidence {
            rule_id: RuleId::MissingCommandName,
            summary: "the substitution captures no stdout and supplies only an exit status".into(),
            kind: EvidenceKind::StaticCommandSubstitutionStatus {
                node_id: node.0.clone(),
            },
        });
    }
}

fn status_only(
    registry: &ProfileRegistry,
    root: &ExecutionUnitResolveRecord,
    command: &CommandFact,
    records: &[ExecutionUnitResolveRecord],
) -> bool {
    let Some(word) = command.command_name.as_deref() else {
        return false;
    };
    if !matches!(
        root.result,
        ResolveInvocationArtifactResult::MissingCommandName { .. }
    ) || command.command_name_runtime_data
        || !command.tokens.is_empty()
        || !command.prefix_assignments.is_empty()
        || command.in_pipeline
        || command.terminator == Some(StatementTerminator::Background)
        || !word.starts_with("$(")
        || command.text.trim() != word
    {
        return false;
    }
    let mut children: Vec<_> = records
        .iter()
        .filter(|child| {
            child.parent_execution_node_id == root.source_node_id
                && matches!(&child.origin_locator,
                ExecutionUnitOriginLocator::CommandNameSubstitutionBody {
                    substitution_index: 0, expression, ..
                } if expression == word)
        })
        .collect();
    children.sort_by_key(|child| child.command_ref.command_index);
    let Some(first) = children.first() else {
        return false;
    };
    let body = &first.parsed_scope;
    children.len() == body.commands.len()
        && children.iter().enumerate().all(|(index, child)| {
            child.parsed_scope == *body
                && child.command_ref.command_index == index
                && read_only(registry, child)
                && static_child_words(&body.commands[index])
                && !records.iter().any(|nested| {
                    nested.parent_execution_node_id == child.source_node_id
                        && nested.source_node_id != child.source_node_id
                })
        })
        && captures_no_stdout(body)
}

fn scope_without_shell_mutations(parsed: &ParsedCommandArtifact) -> bool {
    parsed.status == ParseStatus::Complete
        && parsed.declaration_commands.is_empty()
        && parsed.assignment_commands.is_empty()
        && parsed.function_definitions.is_empty()
        && parsed.for_loops.is_empty()
        && parsed.unset_commands.is_empty()
        && parsed.shell_evaluations.iter().all(|site| {
            // Numbered special/positional parameters are values, not shell
            // variables which could be bound as name references.
            matches!(&site.kind, ShellEvaluationKind::ParameterReference { name }
                if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

fn read_only(registry: &ProfileRegistry, record: &ExecutionUnitResolveRecord) -> bool {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &record.result else {
        return false;
    };
    let Some(command) = record
        .parsed_scope
        .commands
        .get(record.command_ref.command_index)
    else {
        return false;
    };
    let name = resolved.normalized_command_name.as_str();
    let bound = &resolved.bound;
    command.command_name.as_deref() == Some(name)
        && command.prefix_assignments.is_empty()
        && registry.lookup(name).profile.is_some_and(|profile| {
            profile.trust.source == ProfileSourceKind::BuiltIn && profile.primary_name() == name
        })
        && !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && bound.configured_inputs.is_empty()
        && bound.configured_execution_sources.is_empty()
        && bound.payload_projections.is_empty()
        && bound.effects.iter().all(read_effect)
}

fn static_child_words(command: &CommandFact) -> bool {
    command.tokens.iter().all(|token| {
        !token.runtime_data
            && token.implicit_input_source.is_none()
            && token.command_substitutions.is_empty()
            && caushell_parse::decode_static_shell_argument(
                &token.text,
                token.quoted,
                &token.node_kind,
            )
            .is_some()
    })
}

fn captures_no_stdout(body: &ParsedCommandArtifact) -> bool {
    if !scope_without_shell_mutations(body) {
        return false;
    }
    let [redirect] = body.redirections.as_slice() else {
        return false;
    };
    let Some(last) = body.commands.len().checked_sub(1) else {
        return false;
    };
    // A single literal redirect on the final producer discards the capture
    // of a command or an ordinary stdout-only pipeline. Other redirections
    // can retain copies of the entry descriptor or add output sources.
    redirect.kind == RedirectionKind::File
        && redirect.operator.as_deref() == Some(">")
        && matches!(redirect.file_descriptor.as_deref(), None | Some("1"))
        && crate::support::redirection_parent_command_index(body, redirect) == Some(last)
        && redirect.target.as_ref().is_some_and(|target| {
            target.text == "/dev/null"
                && !target.expansion_unresolved
                && target.command_substitutions.is_empty()
        })
        && body.commands.iter().all(|command| {
            !command.guarded
                && !command.conditional_execution
                && command.control_flow_span.is_none()
                && command.subshell_span.is_none()
                && command.terminator != Some(StatementTerminator::Background)
        })
        && body.commands.windows(2).all(|pair| {
            body.raw_command
                .get(pair[0].span.end_byte..pair[1].span.start_byte)
                .is_some_and(|separator| separator.trim() == "|")
        })
        && body
            .raw_command
            .get(..body.commands[0].span.start_byte)
            .is_some_and(|prefix| prefix.trim().is_empty())
        && body
            .raw_command
            .get(redirect.span.end_byte..)
            .is_some_and(|suffix| suffix.trim().is_empty())
}
