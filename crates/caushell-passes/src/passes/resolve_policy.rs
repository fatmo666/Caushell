use caushell_profile::ResolveInvocationArtifactResult;
use caushell_runner::{RunnerContext, SessionAnalysisPass, SessionView};
use std::collections::BTreeSet;

use caushell_types::{
    Decision, EvidenceKind, RuleAction, RuleId, UnresolvedExecutionPayloadSubtype,
};

pub struct ResolvePolicyPass;

impl SessionAnalysisPass for ResolvePolicyPass {
    fn name(&self) -> &'static str {
        "resolve_policy"
    }

    fn run(&self, _session: SessionView<'_>, staged: SessionView<'_>, ctx: &mut RunnerContext) {
        let status_only: BTreeSet<_> = ctx.evidence.iter().filter_map(|evidence| {
            match &evidence.kind {
                EvidenceKind::StaticCommandSubstitutionStatus { node_id } => Some(node_id.as_str()),
                _ => None,
            }
        }).collect();
        let has_unsupported_file = ctx.evidence.iter().any(|e| matches!(&e.kind,
            EvidenceKind::NestedPayloadUnresolved(u)
            if u.reason == caushell_types::NestedPayloadUnresolvedReasonEvidence::UnsupportedLanguage
                && u.context.source == caushell_types::NestedPayloadSourceEvidence::ScriptFileRef));
        let has_unprofiled_execution = ctx.execution_unit_resolve_records().iter().any(|record| {
            matches!(
                record.result,
                ResolveInvocationArtifactResult::NoProfile { .. }
            )
        });
        let files = if has_unsupported_file || has_unprofiled_execution {
            crate::support::file_execution_checks(
                ctx,
                caushell_query::QuerySession::from_session(&staged),
            )
        } else {
            Vec::new()
        };
        let mut escalations: Vec<(RuleId, RuleAction, String)> =
            {
                let policy = &ctx.policy().rule_policy;

                ctx.execution_unit_resolve_records()
                .iter()
                .filter_map(|record| match &record.result {
                    ResolveInvocationArtifactResult::MissingCommandName { gap_kind }
                        if status_only.contains(record.source_node_id.0.as_str())
                            && policy.action_for_resolve_gap(*gap_kind) != RuleAction::Deny => None,
                    ResolveInvocationArtifactResult::MissingCommandName { gap_kind } => Some((
                        RuleId::MissingCommandName,
                        policy.action_for_resolve_gap(*gap_kind),
                        missing_command_name_reason(ctx, record),
                    )),
                    ResolveInvocationArtifactResult::NoProfile {
                        normalized_command_name,
                        gap_kind,
                        ..
                    } => {
                        let action =
                            action_for_no_profile_gap(policy, normalized_command_name, *gap_kind);
                        // Existing file-execution authority belongs to this exact
                        // execution unit and executable slot. Bare names have no
                        // such proof. It cannot erase an explicit command override,
                        // a Deny, or any independent risk in this or a sibling call.
                        let authorized_file = action == RuleAction::NeedApproval
                            && !policy
                                .no_profile
                                .commands
                                .contains_key(normalized_command_name)
                            && files.iter().any(|check| {
                                check.source == record.source_node_id
                                    && check.slot == crate::path::EXECUTABLE_FILE_SLOT
                                    && check.exempt
                                    && check.file_targets_resolved
                            });
                        let expanded_function = action == RuleAction::NeedApproval
                            && !policy.no_profile.commands.contains_key(normalized_command_name)
                            && function_call_was_expanded(ctx, record, normalized_command_name);
                        if authorized_file || expanded_function {
                            None
                        } else {
                            Some((
                                RuleId::NoProfile,
                                action,
                                format!(
                                    "command {} has no registered profile",
                                    normalized_command_name
                                ),
                            ))
                        }
                    }
                    ResolveInvocationArtifactResult::SelectionError {
                        normalized_command_name,
                        gap_kind,
                        error,
                        ..
                    } => Some((
                        RuleId::SelectionError,
                        policy.action_for_resolve_gap(*gap_kind),
                        match error {
                            caushell_profile::BindError::UncertainFunctionBinding { .. }
                            | caushell_profile::BindError::UncertainShellState { .. }
                            | caushell_profile::BindError::UnresolvedAliasExpansion { .. } => {
                                error.to_string()
                            }
                            _ => format!(
                                "command {} matched a profile but invocation selection failed: {}",
                                normalized_command_name, error
                            ),
                        },
                    )),
                    ResolveInvocationArtifactResult::Resolved(resolved)
                        if resolved.bound.operation_semantics_unresolved =>
                    {
                        Some((
                            RuleId::SelectionError,
                            policy.action_for_resolve_gap(
                                caushell_types::ResolveGapKind::OpaqueInvocation,
                            ),
                            format!(
                                "command {} has unresolved operation semantics: {:?}",
                                resolved.normalized_command_name, resolved.bound.residuals
                            ),
                        ))
                    }
                    ResolveInvocationArtifactResult::Resolved(_) => None,
                })
                .collect()
            };

        // Depth truncation is an incomplete analysis, not an unsupported
        // static language literal. Keep it independent of the latter's Observe
        // policy and of the origin-based unresolved-payload deduplication.
        let expansion_limit_action = ctx
            .policy()
            .rule_policy
            .action_for(RuleId::ExecutionExpansionLimit);
        for evidence in &ctx.evidence {
            let has_pending_child = match &evidence.kind {
                EvidenceKind::ExecutionExpansionTruncated(truncated) => {
                    truncated.next_candidate_count > 0
                }
                EvidenceKind::NestedPayloadTruncated(truncated) => {
                    truncated.next_candidate_count > 0
                }
                _ => false,
            };
            if has_pending_child {
                escalations.push((
                    RuleId::ExecutionExpansionLimit,
                    expansion_limit_action,
                    format!(
                        "execution analysis stopped before all child calls were analysed: {}",
                        evidence.summary
                    ),
                ));
            }
        }

        for (evidence, action) in
            unresolved_execution_payload_evidence(ctx).filter_map(|evidence| {
                if let EvidenceKind::NestedPayloadUnresolved(unresolved) = &evidence.kind {
                    if unresolved.reason == caushell_types::NestedPayloadUnresolvedReasonEvidence::UnsupportedLanguage
                        && crate::support::file_reference_is_exempt(&unresolved.context, &files, ctx) { return None; }
                }
                unresolved_execution_payload_action(&ctx.policy().rule_policy, evidence)
                    .map(|action| (evidence, action))
            })
        {
            escalations.push((
                RuleId::NestedPayloadExpansion,
                action,
                format!(
                    "execution payload could not be resolved: {}",
                    evidence.summary
                ),
            ));
        }

        let unresolved_wrapper_action = ctx
            .policy()
            .rule_policy
            .action_for_resolve_gap(caushell_types::ResolveGapKind::UnresolvedWrapperChild);
        if decision_for_rule_action(unresolved_wrapper_action).is_some() {
            for record in ctx.unresolved_dispatch_records() {
                escalations.push((
                    RuleId::SelectionError,
                    unresolved_wrapper_action,
                    format!(
                        "wrapper child command in slot {} at parsed index {} could not be resolved into a singular dispatched command",
                        record.command_slot, record.command_ref.command_index
                    ),
                ));
            }
        }

        for (rule_id, action, reason) in escalations {
            propose_gap_escalation(ctx, self.name(), rule_id, action, reason);
        }
    }
}

fn function_call_was_expanded(
    ctx: &RunnerContext,
    record: &caushell_runner::ExecutionUnitResolveRecord,
    name: &str,
) -> bool {
    ctx.expanded_function_calls()
        .get(&record.source_node_id)
        .is_some_and(|expanded_name| expanded_name == name)
}

fn propose_gap_escalation(
    ctx: &mut RunnerContext,
    pass_name: &str,
    rule_id: RuleId,
    action: RuleAction,
    reason: String,
) {
    let Some(decision) = decision_for_rule_action(action) else {
        return;
    };

    ctx.propose_decision(pass_name, rule_id, decision, reason);
}

fn decision_for_rule_action(action: RuleAction) -> Option<Decision> {
    match action {
        RuleAction::Observe => None,
        RuleAction::NeedApproval => Some(Decision::NeedApproval),
        RuleAction::Deny => Some(Decision::Deny),
    }
}

fn action_for_no_profile_gap(
    policy: &caushell_types::RulePolicy,
    normalized_command_name: &str,
    gap_kind: caushell_types::ResolveGapKind,
) -> RuleAction {
    // Specific command and gap overrides remain effective when the built-in
    // unknown-command fallback is NeedApproval rather than Observe.
    policy
        .no_profile
        .commands
        .get(normalized_command_name)
        .copied()
        .unwrap_or_else(|| {
            if policy.no_profile.action == RuleAction::Deny {
                RuleAction::Deny
            } else {
                policy
                    .resolve_gap
                    .defaults
                    .get(&gap_kind)
                    .copied()
                    .unwrap_or(policy.no_profile.action)
            }
        })
}

fn missing_command_name_reason(
    ctx: &RunnerContext,
    record: &caushell_runner::ExecutionUnitResolveRecord,
) -> String {
    if matches!(
        record.result,
        ResolveInvocationArtifactResult::MissingCommandName {
            gap_kind: caushell_types::ResolveGapKind::OpaqueInvocation
        }
    ) && let Some(diagnostic) = record
        .parsed_scope
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.node_kind == "execution_body")
    {
        return diagnostic.text.clone();
    }
    let command = record
        .parsed_scope
        .commands
        .get(record.command_ref.command_index);
    let action = command
        .map(|command| command.text.as_str())
        .filter(|text| !text.trim().is_empty())
        .or_else(|| {
            (!record.rendered_command_text.trim().is_empty())
                .then_some(record.rendered_command_text.as_str())
        })
        .unwrap_or(ctx.request().command.as_str());
    let executable = command
        .and_then(|command| {
            command
                .command_name
                .as_deref()
                .or_else(|| command.tokens.first().map(|token| token.text.as_str()))
        })
        .map(str::to_string)
        .or_else(|| {
            let parsed = caushell_parse::parse_command(action, record.shell_kind).ok()?;
            let command = parsed.commands.first()?;
            command
                .command_name
                .as_deref()
                .or_else(|| command.tokens.first().map(|token| token.text.as_str()))
                .map(str::to_string)
        });

    let executable = executable.as_deref().unwrap_or("<unknown>");
    let cause = unresolved_executable_cause(executable);
    format!(
        "could not resolve shell action {:?}: executable token {:?} {}",
        concise(action),
        concise(executable),
        cause
    )
}

fn unresolved_executable_cause(executable: &str) -> String {
    if executable.contains("$(") || executable.contains('`') {
        return "is produced by command substitution, whose output is not known before execution"
            .to_string();
    }
    if executable.contains("<(") || executable.contains(">(") {
        return "contains process substitution and does not identify one exact executable before execution"
            .to_string();
    }
    if let Some(variable) = first_shell_variable_name(executable) {
        return format!(
            "depends on variable {:?}, whose exact value is not known before execution",
            variable
        );
    }
    if executable == "<unknown>" {
        return "could not be identified before execution".to_string();
    }

    "does not identify one exact executable before execution".to_string()
}

fn first_shell_variable_name(text: &str) -> Option<String> {
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            let name = chars
                .by_ref()
                .take_while(|ch| *ch != '}')
                .collect::<String>();
            if is_shell_variable_name(&name) {
                return Some(name);
            }
            continue;
        }

        let mut name = String::new();
        while chars
            .peek()
            .copied()
            .is_some_and(|ch| ch == '_' || ch.is_ascii_alphanumeric())
        {
            name.push(chars.next().expect("peeked character must exist"));
        }
        if is_shell_variable_name(&name) {
            return Some(name);
        }
    }
    None
}

fn is_shell_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn concise(text: &str) -> String {
    const MAX_CHARS: usize = 240;
    let normalized = text.trim();
    if normalized.chars().count() <= MAX_CHARS {
        return normalized.to_string();
    }

    let mut value = normalized.chars().take(MAX_CHARS).collect::<String>();
    value.push_str("...");
    value
}

fn unresolved_execution_payload_evidence(
    ctx: &RunnerContext,
) -> impl Iterator<Item = &caushell_types::Evidence> {
    let resolved_execution_payloads: BTreeSet<(usize, String, String)> = ctx
        .evidence
        .iter()
        .filter_map(|evidence| match &evidence.kind {
            EvidenceKind::NestedPayloadParsed(parsed)
                if matches!(
                    parsed.context.origin,
                    caushell_types::NestedPayloadOriginEvidence::Parameter { .. }
                        | caushell_types::NestedPayloadOriginEvidence::NativeChildShell { .. }
                        | caushell_types::NestedPayloadOriginEvidence::FormImplicitInput
                        | caushell_types::NestedPayloadOriginEvidence::ConfigDefinedTask { .. }
                ) =>
            {
                Some((
                    parsed.context.root_command_index,
                    nested_payload_owner_key(&parsed.context),
                    nested_payload_origin_key(&parsed.context.origin),
                ))
            }
            _ => None,
        })
        .collect();

    ctx.evidence
        .iter()
        .filter(move |evidence| match &evidence.kind {
            EvidenceKind::NestedPayloadUnresolved(unresolved)
                if evidence.rule_id == RuleId::NestedPayloadExpansion
                    && matches!(
                        unresolved.context.origin,
                        caushell_types::NestedPayloadOriginEvidence::Parameter { .. }
                            | caushell_types::NestedPayloadOriginEvidence::NativeChildShell { .. }
                            | caushell_types::NestedPayloadOriginEvidence::FormImplicitInput
                            | caushell_types::NestedPayloadOriginEvidence::ConfigDefinedTask { .. }
                    ) =>
            {
                // A parsed shell record sharing an origin cannot resolve a
                // separately declared opaque executable-language boundary.
                unresolved.unresolved_execution_payload_subtype
                    == Some(UnresolvedExecutionPayloadSubtype::OpaqueNonShell)
                    || !resolved_execution_payloads.contains(&(
                        unresolved.context.root_command_index,
                        nested_payload_owner_key(&unresolved.context),
                        nested_payload_origin_key(&unresolved.context.origin),
                    ))
            }
            _ => false,
        })
}

fn unresolved_execution_payload_action(
    policy: &caushell_types::RulePolicy,
    evidence: &caushell_types::Evidence,
) -> Option<RuleAction> {
    let EvidenceKind::NestedPayloadUnresolved(unresolved) = &evidence.kind else {
        return None;
    };

    let action = unresolved
        .unresolved_execution_payload_subtype
        .map(|subtype| policy.action_for_unresolved_execution_payload_subtype(subtype))
        .unwrap_or_else(|| {
            policy.action_for_unresolved_execution_payload_subtype(
                UnresolvedExecutionPayloadSubtype::UnknownPayloadShape,
            )
        });

    decision_for_rule_action(action).map(|_| action)
}

fn nested_payload_owner_key(context: &caushell_types::NestedPayloadContextEvidence) -> String {
    // Same-named slots in distinct execution units are not the same payload.
    format!(
        "{:?}:{:?}:{:?}",
        context.parent_ref, context.language, context.source
    )
}

fn nested_payload_origin_key(origin: &caushell_types::NestedPayloadOriginEvidence) -> String {
    match origin {
        caushell_types::NestedPayloadOriginEvidence::NativeChildShell { slot_name } => {
            format!("native_child_shell:{slot_name}")
        }
        caushell_types::NestedPayloadOriginEvidence::Parameter { slot_name } => {
            format!("parameter:{slot_name}")
        }
        caushell_types::NestedPayloadOriginEvidence::FormImplicitInput => {
            "form_implicit_input".to_string()
        }
        caushell_types::NestedPayloadOriginEvidence::ConfigDefinedTask {
            config_path,
            task_name,
        } => format!("config_defined_task:{config_path}:{task_name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::ResolvePolicyPass;
    use caushell_graph::NodeId;
    use caushell_graph::SessionGraph;
    use caushell_parse::SourceSpan;
    use caushell_profile::{BindError, ResolveInvocationArtifactResult};
    use caushell_runner::{
        ExecutionUnitInheritedScope, ExecutionUnitOriginKind, ExecutionUnitOriginLocator,
        ExecutionUnitResolveRecord, ParsedCommandRef, PassRunner, RunnerContext, SessionView,
        UnresolvedDispatchRecord,
    };
    use caushell_types::{
        CheckRequest, CommandSequenceNo, Decision, Evidence, NestedPayloadContextEvidence,
        NestedPayloadInputEvidence, NestedPayloadLanguageEvidence, NestedPayloadOriginEvidence,
        NestedPayloadParentEvidence, NestedPayloadSourceEvidence,
        NestedPayloadUnresolvedReasonEvidence, NoProfilePolicy, PolicyConfig, ResolveGapKind,
        ResolveGapPolicy, RuleAction, RuleId, RulePolicy, RuntimeMetadata, SessionId,
        SessionSummary, ShellKind, UnresolvedExecutionPayloadSubtype,
    };

    fn sample_request(command: &str) -> CheckRequest {
        CheckRequest {
            session_id: SessionId::new("sess-1"),
            sequence_no: CommandSequenceNo::new(1),
            command: command.to_string(),
            shell_state_before: caushell_types::ShellStateSnapshot::new("/tmp/project".to_string()),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "claude_code".to_string(),
                tool_name: Some("Bash".to_string()),
                shell_runtime_capabilities:
                    caushell_types::ShellRuntimeCapabilities::persistent_shell(),
            },
            home: Some("/home/alice".to_string()),
            workspace_root: Some("/tmp/project".to_string()),
        }
    }

    fn empty_span() -> SourceSpan {
        SourceSpan {
            start_byte: 0,
            end_byte: 0,
            start_row: 0,
            start_column: 0,
            end_row: 0,
            end_column: 0,
        }
    }

    fn empty_parsed_scope() -> caushell_parse::ParsedCommandArtifact {
        caushell_parse::ParsedCommandArtifact {
            raw_command: String::new(),
            shell_kind: ShellKind::Bash,
            commands: Vec::new(),
            status: caushell_parse::ParseStatus::Complete,
            declaration_commands: Vec::new(),
            assignment_commands: Vec::new(),
            for_loops: Vec::new(),
            unset_commands: Vec::new(),
            shell_evaluations: Vec::new(),
            function_definitions: Vec::new(),
            redirections: Vec::new(),
            diagnostics: Vec::new(),
            status_conditions: Vec::new(),
        }
    }

    fn run_pass(
        policy: PolicyConfig,
        records: Vec<ExecutionUnitResolveRecord>,
        unresolved_dispatch_records: Vec<UnresolvedDispatchRecord>,
        evidence: Vec<Evidence>,
        command: &str,
    ) -> RunnerContext {
        let mut runner = PassRunner::new();
        runner.register_session_analysis_pass(ResolvePolicyPass);

        let graph = SessionGraph::new();
        let summary = SessionSummary::new();
        let mut ctx = RunnerContext::with_policy(sample_request(command), policy);
        ctx.set_execution_unit_resolve_records(records);
        ctx.set_unresolved_dispatch_records(unresolved_dispatch_records);
        for item in evidence {
            ctx.add_evidence(item);
        }

        runner.run(SessionView::new(&graph, &summary), &mut ctx);
        ctx
    }

    fn execution_unit_record(
        source_node_id: &str,
        command_index: usize,
        result: ResolveInvocationArtifactResult,
    ) -> ExecutionUnitResolveRecord {
        ExecutionUnitResolveRecord {
            source_node_id: NodeId::new(source_node_id),
            command_ref: ParsedCommandRef::new(command_index, empty_span()),
            parsed_scope: empty_parsed_scope(),
            rendered_command_text: String::new(),
            result,
            shell_kind: ShellKind::Bash,
            root_command_index: command_index,
            depth: 0,
            parent_execution_node_id: NodeId::new(source_node_id),
            bindings: caushell_profile::SessionBindings::default(),
            origin_kind: ExecutionUnitOriginKind::TopLevel,
            origin_index: command_index,
            origin_locator: ExecutionUnitOriginLocator::None,
            inherited_scope: ExecutionUnitInheritedScope::default(),
        }
    }

    #[test]
    fn resolve_policy_pass_requires_approval_for_no_profile_under_default_policy() {
        let ctx = run_pass(
            PolicyConfig::default(),
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::NoProfile {
                    normalized_command_name: "unknown-tool".to_string(),
                    gap_kind: ResolveGapKind::NoProfile,
                    executable_word: None,
                    approval_network_effects: None,
                },
            )],
            Vec::new(),
            Vec::new(),
            "unknown-tool --help",
        );

        assert_eq!(ctx.executed_passes, vec!["resolve_policy".to_string()]);
        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::NoProfile);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
    }

    #[test]
    fn resolve_policy_pass_requires_approval_for_unrecognized_forms() {
        for (gap_kind, error) in [
            (
                ResolveGapKind::UnknownSubcommandPath,
                BindError::UnknownSubcommand {
                    command_name: "fixture".into(),
                    attempted_path: vec!["unknown".into()],
                },
            ),
            (
                ResolveGapKind::FormSelectionAmbiguous,
                BindError::MultipleFormsMatched {
                    command_name: "fixture".into(),
                    form_ids: vec!["first".into(), "second".into()],
                },
            ),
            (
                ResolveGapKind::FormSelectionUnmatched,
                BindError::NoFormMatched {
                    command_name: "fixture".into(),
                },
            ),
        ] {
            let ctx = run_pass(
                PolicyConfig::default(),
                vec![execution_unit_record(
                    "fixture-call",
                    0,
                    ResolveInvocationArtifactResult::SelectionError {
                        normalized_command_name: "fixture".into(),
                        gap_kind,
                        error,
                        partial_bound: None,
                    },
                )],
                Vec::new(),
                Vec::new(),
                "fixture unknown",
            );
            assert_eq!(ctx.decision_proposals.len(), 1, "{gap_kind:?}");
            assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
            assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::SelectionError);
        }
    }

    #[test]
    fn resolve_policy_pass_applies_command_specific_no_profile_override() {
        let mut policy = PolicyConfig::default();
        policy.rule_policy.no_profile = NoProfilePolicy {
            action: RuleAction::Observe,
            commands: std::collections::BTreeMap::from([("sudo".to_string(), RuleAction::Deny)]),
        };

        let ctx = run_pass(
            policy,
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::NoProfile {
                    normalized_command_name: "sudo".to_string(),
                    gap_kind: ResolveGapKind::NoProfile,
                    executable_word: None,
                    approval_network_effects: None,
                },
            )],
            Vec::new(),
            Vec::new(),
            "sudo whoami",
        );

        assert_eq!(ctx.decision_proposals[0].decision, Decision::Deny);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::NoProfile);
        assert_eq!(
            ctx.decision_proposals[0].reason,
            "command sudo has no registered profile"
        );
    }

    #[test]
    fn resolve_policy_pass_escalates_missing_command_name() {
        let ctx = run_pass(
            PolicyConfig::default(),
            vec![execution_unit_record(
                "command:sess-1:1:0",
                2,
                ResolveInvocationArtifactResult::MissingCommandName {
                    gap_kind: ResolveGapKind::MissingCommandName,
                },
            )],
            Vec::new(),
            Vec::new(),
            "$USER_CMD",
        );

        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(
            ctx.decision_proposals[0].rule_id,
            RuleId::MissingCommandName
        );
        assert_eq!(
            ctx.decision_proposals[0].reason,
            "could not resolve shell action \"$USER_CMD\": executable token \"$USER_CMD\" depends on variable \"USER_CMD\", whose exact value is not known before execution"
        );
    }

    #[test]
    fn resolve_policy_pass_explains_unresolved_command_substitution() {
        let ctx = run_pass(
            PolicyConfig::default(),
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::MissingCommandName {
                    gap_kind: ResolveGapKind::DynamicCommandTarget,
                },
            )],
            Vec::new(),
            Vec::new(),
            "$(printf tool) --help",
        );

        assert_eq!(
            ctx.decision_proposals[0].reason,
            "could not resolve shell action \"$(printf tool) --help\": executable token \"$(printf tool)\" is produced by command substitution, whose output is not known before execution"
        );
    }

    #[test]
    fn resolve_policy_pass_escalates_selection_error_per_policy() {
        let ctx = run_pass(
            PolicyConfig {
                analysis_budget: Default::default(),
                mutation_path_exemptions: caushell_types::default_mutation_path_exemptions(),
                rule_policy: RulePolicy {
                    resolve_gap: ResolveGapPolicy {
                        defaults: std::collections::BTreeMap::from([(
                            ResolveGapKind::FormSelectionAmbiguous,
                            RuleAction::Deny,
                        )]),
                        unresolved_execution_payload_subtypes: std::collections::BTreeMap::new(),
                    },
                    ..RulePolicy::default()
                },
                semantic_expansion: caushell_types::SemanticExpansionPolicy::default(),
                runtime_taint: caushell_types::RuntimeTaintPolicy::default(),
                sensitive_paths: caushell_types::SensitivePathPolicy::default(),
                path_trust_sets: std::collections::BTreeMap::new(),
            },
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::SelectionError {
                    normalized_command_name: "bash".to_string(),
                    gap_kind: ResolveGapKind::FormSelectionAmbiguous,
                    error: BindError::MultipleFormsMatched {
                        command_name: "bash".to_string(),
                        form_ids: vec![
                            "stdin_script_implicit".to_string(),
                            "interactive".to_string(),
                        ],
                    },
                    partial_bound: None,
                },
            )],
            Vec::new(),
            Vec::new(),
            "bash",
        );

        assert_eq!(ctx.decision_proposals[0].decision, Decision::Deny);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::SelectionError);
        assert_eq!(
            ctx.decision_proposals[0].reason,
            r#"command bash matched a profile but invocation selection failed: multiple forms matched for command "bash": ["stdin_script_implicit", "interactive"]"#
        );
    }

    #[test]
    fn resolve_policy_pass_escalates_no_profile_from_derived_invocation() {
        let mut policy = PolicyConfig::default();
        policy.rule_policy.no_profile = NoProfilePolicy {
            action: RuleAction::Observe,
            commands: std::collections::BTreeMap::from([(
                "unknown-tool".to_string(),
                RuleAction::NeedApproval,
            )]),
        };

        let ctx = run_pass(
            policy,
            vec![execution_unit_record(
                "derived-dispatch:sess-1:1:0:0",
                0,
                ResolveInvocationArtifactResult::NoProfile {
                    normalized_command_name: "unknown-tool".to_string(),
                    gap_kind: ResolveGapKind::NoProfile,
                    executable_word: None,
                    approval_network_effects: None,
                },
            )],
            Vec::new(),
            Vec::new(),
            "sudo unknown-tool --help",
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::NoProfile);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(
            ctx.decision_proposals[0].reason,
            "command unknown-tool has no registered profile"
        );
    }

    #[test]
    fn resolve_policy_pass_requires_approval_for_unknown_subcommand_gap_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::SelectionError {
                    normalized_command_name: "git".to_string(),
                    gap_kind: ResolveGapKind::UnknownSubcommandPath,
                    error: BindError::UnknownSubcommand {
                        command_name: "git".to_string(),
                        attempted_path: vec!["diff".to_string()],
                    },
                    partial_bound: None,
                },
            )],
            Vec::new(),
            Vec::new(),
            "git diff",
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::SelectionError);
    }

    #[test]
    fn resolve_policy_pass_escalates_dynamic_command_target_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            vec![execution_unit_record(
                "command:sess-1:1:0",
                0,
                ResolveInvocationArtifactResult::MissingCommandName {
                    gap_kind: ResolveGapKind::DynamicCommandTarget,
                },
            )],
            Vec::new(),
            Vec::new(),
            "$USER_CMD --help",
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(
            ctx.decision_proposals[0].rule_id,
            RuleId::MissingCommandName
        );
    }

    #[test]
    fn resolve_policy_pass_escalates_unresolved_execution_payload_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![Evidence::nested_payload_unresolved(
                sample_nested_payload_context("payload"),
                NestedPayloadUnresolvedReasonEvidence::MissingBinding {
                    variable_name: "USER_CMD".to_string(),
                },
                Some(UnresolvedExecutionPayloadSubtype::DynamicInlinePayload),
            )],
            r#"bash -c "$USER_CMD""#,
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(
            ctx.decision_proposals[0].rule_id,
            RuleId::NestedPayloadExpansion
        );
        assert_eq!(
            ctx.decision_proposals[0].reason,
            "execution payload could not be resolved: nested payload record 0 at depth 1 could not be materialized because variable USER_CMD is missing"
        );
    }

    #[test]
    fn resolve_policy_pass_escalates_unresolved_config_defined_task() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![Evidence::nested_payload_unresolved(
                NestedPayloadContextEvidence {
                    origin: NestedPayloadOriginEvidence::ConfigDefinedTask {
                        config_path: "/tmp/project/package.json".to_string(),
                        task_name: "build".to_string(),
                    },
                    ..sample_nested_payload_context("payload")
                },
                NestedPayloadUnresolvedReasonEvidence::MissingBinding {
                    variable_name: "USER_CMD".to_string(),
                },
                None,
            )],
            "npm run build",
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
    }

    #[test]
    fn resolve_policy_pass_escalates_unresolved_wrapper_child_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            vec![UnresolvedDispatchRecord::new(
                NodeId::new("command:sess-1:1:0"),
                ParsedCommandRef::new(0, empty_span()),
                0,
                "wrapped_command",
            )],
            Vec::new(),
            r#"sudo "$USER_CMD""#,
        );

        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(ctx.decision_proposals[0].rule_id, RuleId::SelectionError);
        assert_eq!(
            ctx.decision_proposals[0].reason,
            "wrapper child command in slot wrapped_command at parsed index 0 could not be resolved into a singular dispatched command"
        );
    }

    #[test]
    fn resolve_policy_pass_observes_static_inline_unresolved_execution_payload_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![Evidence::nested_payload_unresolved(
                NestedPayloadContextEvidence {
                    input: NestedPayloadInputEvidence::ArgumentFragments {
                        text: "print(1)".to_string(),
                        fragments: vec![],
                    },
                    ..sample_nested_payload_context("payload")
                },
                NestedPayloadUnresolvedReasonEvidence::UnsupportedLanguage,
                Some(UnresolvedExecutionPayloadSubtype::StaticInlineLiteral),
            )],
            r#"python -c 'print(1)'"#,
        );

        assert!(ctx.decision_proposals.is_empty());
    }

    #[test]
    fn resolve_policy_pass_observes_static_heredoc_unresolved_execution_payload_by_default() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![Evidence::nested_payload_unresolved(
                NestedPayloadContextEvidence {
                    origin: NestedPayloadOriginEvidence::FormImplicitInput,
                    input: NestedPayloadInputEvidence::LiteralText {
                        text: "print(1)\n".to_string(),
                    },
                    ..sample_nested_payload_context("payload")
                },
                NestedPayloadUnresolvedReasonEvidence::UnsupportedLanguage,
                Some(UnresolvedExecutionPayloadSubtype::StaticHeredocLiteral),
            )],
            "python <<'PY'\nprint(1)\nPY",
        );

        assert!(ctx.decision_proposals.is_empty());
    }

    #[test]
    fn parsed_shell_with_same_origin_does_not_hide_an_opaque_language_boundary() {
        let context = sample_nested_payload_context("payload");
        let mut opaque_context = context.clone();
        opaque_context.language = caushell_types::NestedPayloadLanguageEvidence::Opaque;
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![
                Evidence::nested_payload_parsed(context, ShellKind::Bash, 1),
                Evidence::nested_payload_unresolved(
                    opaque_context,
                    NestedPayloadUnresolvedReasonEvidence::UnsupportedLanguage,
                    Some(UnresolvedExecutionPayloadSubtype::OpaqueNonShell),
                ),
            ],
            "opaque-fixture ...",
        );
        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
    }

    #[test]
    fn parsed_payload_cannot_resolve_another_execution_units_same_named_slot() {
        let mut parsed = sample_nested_payload_context("script_path");
        parsed.parent_ref = NestedPayloadParentEvidence::DerivedInvocation {
            node_id: "child:1".into(),
        };
        parsed.source = NestedPayloadSourceEvidence::ScriptFileRef;
        let mut unresolved = parsed.clone();
        unresolved.record_id += 1;
        unresolved.parent_ref = NestedPayloadParentEvidence::DerivedInvocation {
            node_id: "child:2".into(),
        };
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![
                Evidence::nested_payload_parsed(parsed, ShellKind::Bash, 1),
                Evidence::nested_payload_unresolved(
                    unresolved,
                    NestedPayloadUnresolvedReasonEvidence::RequiresImplicitInput {
                        source: caushell_types::ImplicitInputSource::DispatchOutput,
                    },
                    Some(UnresolvedExecutionPayloadSubtype::ExternalStreamPayload),
                ),
            ],
            "bash -c 'source known; source unknown'",
        );
        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
    }

    #[test]
    fn truncated_payload_is_not_hidden_by_a_parsed_payload_with_the_same_origin() {
        let context = sample_nested_payload_context("payload");
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![
                Evidence::nested_payload_parsed(context.clone(), ShellKind::Bash, 1),
                Evidence::nested_payload_truncated(context, 8, 1),
            ],
            "bash -c ...",
        );
        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(
            ctx.decision_proposals[0].rule_id,
            RuleId::ExecutionExpansionLimit
        );
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
    }

    #[test]
    fn no_pending_child_does_not_trigger_the_budget_rule() {
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![
                Evidence::nested_payload_truncated(sample_nested_payload_context("payload"), 8, 0),
                Evidence::execution_expansion_truncated("node", "echo ok", 0, 8, 8, 0),
            ],
            "echo ok",
        );
        assert!(ctx.decision_proposals.is_empty());
    }

    #[test]
    fn static_literal_observe_policy_does_not_disable_depth_truncation_approval() {
        let evidence = Evidence::execution_expansion_truncated("node", "env echo ok", 0, 8, 8, 1);
        let ctx = run_pass(
            PolicyConfig::default(),
            Vec::new(),
            Vec::new(),
            vec![evidence],
            "env echo ok",
        );
        assert_eq!(ctx.decision_proposals.len(), 1);
        assert_eq!(ctx.decision_proposals[0].decision, Decision::NeedApproval);
        assert_eq!(ctx.decision_proposals[0].source_pass, "resolve_policy");
    }

    fn sample_nested_payload_context(slot_name: &str) -> NestedPayloadContextEvidence {
        NestedPayloadContextEvidence {
            record_id: 0,
            parent_ref: NestedPayloadParentEvidence::RootCommand { command_index: 0 },
            root_command_index: 0,
            depth: 1,
            language: NestedPayloadLanguageEvidence::Bash,
            source: NestedPayloadSourceEvidence::DynamicReference,
            origin: NestedPayloadOriginEvidence::Parameter {
                slot_name: slot_name.to_string(),
            },
            input: NestedPayloadInputEvidence::ArgumentFragments {
                text: "$USER_CMD".to_string(),
                fragments: Vec::new(),
            },
        }
    }
}
