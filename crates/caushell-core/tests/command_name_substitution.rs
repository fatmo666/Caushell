//! Static shell judgments. Fixture commands are never executed.
use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckIntent, CheckRequest, CheckResponse, CommandSequenceNo, Decision, DerivedInvocationOrigin,
    EvidenceKind, RuleId, RuntimeMetadata, SessionId, ShellKind, ShellRuntimeCapabilities,
    ShellStateSnapshot,
};

fn judge(command: &str) -> CheckResponse {
    ShellQueryCore::new()
        .try_check_with_intent(CheckRequest {
            command: command.into(),
            shell_kind: ShellKind::Bash,
            session_id: SessionId::new("command-name-substitution"),
            sequence_no: CommandSequenceNo::new(1),
            shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
            workspace_root: Some("/bench/workspace".into()),
            home: Some("/home/benchmark-user".into()),
            runtime: RuntimeMetadata {
                runtime_name: "static-fixture".into(),
                tool_name: Some("Bash".into()),
                shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
            },
        }, CheckIntent::JudgeOnly)
        .unwrap()
        .response
}

fn status_only(response: &CheckResponse) -> usize {
    response
        .decision_trace
        .evidence
        .iter()
        .filter(|item| {
            matches!(
                item.kind,
                EvidenceKind::StaticCommandSubstitutionStatus { .. }
            )
        })
        .count()
}

#[test]
fn unproved_outer_invocation_preserves_substitution_body() {
    let result = judge(concat!(
        "echo $0\n",
        "if $(printf fixture | cat >/dev/null); then echo yes; else echo no; fi\n",
        "if $(printenv FIXTURE 1>/dev/null); then echo set; fi",
    ));
    assert_eq!(result.decision, Decision::NeedApproval, "{:?}", result.reasons);
    assert_eq!(status_only(&result), 0);
    let mut children: Vec<_> = result
        .decision_trace
        .derived_invocations
        .iter()
        .filter_map(|row| {
            matches!(
                row.origin,
                DerivedInvocationOrigin::CommandNameSubstitutionBody { .. }
            )
            .then(|| row.command_name.as_deref())
            .flatten()
        })
        .collect();
    children.sort_unstable();
    assert_eq!(children, ["cat", "printenv", "printf"]);
}

#[test]
fn inner_redirection_is_checked_before_resolving_outer_invocation() {
    let result = judge("if $(printf fixture >/outside/fixture); then echo yes; fi");
    assert_eq!(result.decision, Decision::NeedApproval);
    assert_eq!(status_only(&result), 0);
    assert!(
        result
            .decision_trace
            .decision_proposals
            .iter()
            .any(|proposal| { proposal.rule_id == RuleId::OutsideWorkspaceMutation })
    );
}

#[test]
fn a_possible_command_word_retains_its_check() {
    for command in [
        "if $(printf fixture); then echo yes; fi",
        "if $(printf fixture 2>/dev/null); then echo yes; fi",
        "if $(printf quiet >/dev/null; printf fixture); then echo yes; fi",
        "if $(printf fixture >/dev/null) echo; then echo yes; fi",
    ] {
        let result = judge(command);
        assert_eq!(result.decision, Decision::NeedApproval, "{command}");
        assert_eq!(status_only(&result), 0, "{command}");
    }
}
