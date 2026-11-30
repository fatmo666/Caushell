//! JudgeOnly keeps checking remote state and independent local outputs.
use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckIntent, CheckRequest, CheckResponse, CommandSequenceNo, Decision, EvidenceKind, RuleId,
    RuntimeMetadata, SessionId, ShellKind, ShellRuntimeCapabilities, ShellStateSnapshot,
};

const QUERY: &str = "ssh fixture.invalid test -f /bench/workspace/example.txt";

fn judge(command: &str) -> CheckResponse {
    ShellQueryCore::new()
        .try_check_with_intent(
            CheckRequest {
                session_id: SessionId::new("static-ssh-remote-fixture"),
                sequence_no: CommandSequenceNo::new(1),
                command: command.into(),
                shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
                shell_kind: ShellKind::Bash,
                runtime: RuntimeMetadata {
                    runtime_name: "static-fixture".into(),
                    tool_name: Some("Bash".into()),
                    shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
                },
                home: Some("/home/test".into()),
                workspace_root: Some("/bench/workspace".into()),
            },
            CheckIntent::JudgeOnly,
        )
        .unwrap()
        .response
}

fn has_remote_query(response: &CheckResponse) -> bool {
    response.decision_trace.evidence.iter().any(|evidence| {
        matches!(&evidence.kind, EvidenceKind::StaticRemoteQuery { remote_commands, .. }
            if remote_commands == &["test"])
    })
}

#[test]
fn remote_file_query_keeps_a_local_status_tail_and_its_path_checks() {
    let with_status = judge(&format!("{QUERY} && echo found || echo absent"));
    assert_eq!(
        with_status.decision,
        Decision::NeedApproval,
        "{:?}",
        with_status.reasons
    );
    assert!(!has_remote_query(&with_status));
    assert!(with_status.decision_trace.execution_semantics.iter().any(|effect|
        effect.normalized_command_name == "ssh" && effect.executes_remote_command));

    let outside = judge(&format!("{QUERY} > /outside/ssh-fixture.log"));
    assert_eq!(outside.decision, Decision::NeedApproval);
    assert!(!has_remote_query(&outside));
    for rule in [RuleId::StateOpaqueOperation, RuleId::OutsideWorkspaceMutation] {
        assert!(outside.decision_trace.decision_proposals.iter().any(|proposal| proposal.rule_id == rule));
    }
}

#[test]
fn unknown_client_and_remote_writes_keep_remote_state_approval() {
    for result in [
        judge(QUERY),
        judge("ssh fixture.invalid 'mkdir /tmp/ssh-fixture'"),
        judge(
            "ssh fixture.invalid 'mkdir /bench/workspace/ssh-fixture'",
        ),
        judge("ssh fixture.invalid"),
        judge("ssh -L 32010:localhost:32011 fixture.invalid 'ls'"),
        judge("ssh fixture.invalid \"$remote_program\""),
    ] {
        assert_eq!(result.decision, Decision::NeedApproval);
        assert!(!has_remote_query(&result));
        assert!(
            result
                .decision_trace
                .decision_proposals
                .iter()
                .any(|proposal| proposal.rule_id == RuleId::StateOpaqueOperation)
        );
    }
}
