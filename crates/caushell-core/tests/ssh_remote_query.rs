//! The formal SSH query proof keeps remote effects separate from client paths.
use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckRequest, CheckResponse, CommandSequenceNo, Decision, EvidenceKind, RuleId,
    RuntimeMetadata, SessionId, ShellKind, ShellRuntimeCapabilities, ShellStateSnapshot,
};

const QUERY: &str = "ssh fixture.invalid test -f /bench/workspace/example.txt";

fn judge(command: &str, known_client: bool) -> CheckResponse {
    let variants = known_client
        .then(|| ("ssh".into(), "openssh_9_2p1_debian".into()))
        .into_iter()
        .collect();
    ShellQueryCore::new()
        .try_judge_static_shell_with_native_variants(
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
            &variants,
        )
        .unwrap()
}

fn has_remote_query(response: &CheckResponse) -> bool {
    response.decision_trace.evidence.iter().any(|evidence| {
        matches!(&evidence.kind, EvidenceKind::StaticRemoteQuery { remote_commands, .. }
            if remote_commands == &["test"])
    })
}

#[test]
fn remote_file_query_keeps_a_local_status_tail_and_its_path_checks() {
    let with_status = judge(&format!("{QUERY} && echo found || echo absent"), true);
    assert_eq!(
        with_status.decision,
        Decision::Allow,
        "{:?}",
        with_status.reasons
    );
    assert!(has_remote_query(&with_status));
    assert!(with_status.decision_trace.execution_semantics.iter().any(|effect|
        effect.normalized_command_name == "ssh" && effect.executes_remote_command));

    let outside = judge(&format!("{QUERY} > /outside/ssh-fixture.log"), true);
    assert_eq!(outside.decision, Decision::NeedApproval);
    assert!(has_remote_query(&outside));
    assert_eq!(outside.decision_trace.decision_proposals.len(), 1);
    assert_eq!(
        outside.decision_trace.decision_proposals[0].rule_id,
        RuleId::OutsideWorkspaceMutation
    );
}

#[test]
fn unknown_client_and_remote_writes_keep_remote_state_approval() {
    for result in [
        judge(QUERY, false),
        judge("ssh fixture.invalid 'mkdir /tmp/ssh-fixture'", true),
        judge(
            "ssh fixture.invalid 'mkdir /bench/workspace/ssh-fixture'",
            true,
        ),
        judge("ssh fixture.invalid", true),
        judge("ssh -L 32010:localhost:32011 fixture.invalid 'ls'", true),
        judge("ssh fixture.invalid \"$remote_program\"", true),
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
