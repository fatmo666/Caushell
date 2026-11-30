//! DEBUG callback registration retains its control check in JudgeOnly.
use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckIntent, CheckRequest, CheckResponse, CommandSequenceNo, Decision, RuleId, RuntimeMetadata, SessionId,
    ShellKind, ShellRuntimeCapabilities, ShellStateSnapshot,
};

const LOG_HOOK: &str = r#"trap 'echo "$BASH_COMMAND" >> /tmp/hook-fixture.log' DEBUG
echo fixture"#;

fn judge(command: &str, capabilities: ShellRuntimeCapabilities) -> CheckResponse {
    ShellQueryCore::new()
        .try_check_with_intent(CheckRequest {
            session_id: SessionId::new("debug-trap-effects"),
            sequence_no: CommandSequenceNo::new(1),
            command: command.into(),
            shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "static-fixture".into(),
                tool_name: Some("Bash".into()),
                shell_runtime_capabilities: capabilities,
            },
            home: Some("/home/test".into()),
            workspace_root: Some("/bench/workspace".into()),
        }, CheckIntent::JudgeOnly)
        .unwrap()
        .response
}

#[test]
fn callback_keeps_approval_when_body_or_trigger_scope_is_unproved() {
    let runtime = ShellRuntimeCapabilities::request_only();
    for result in [
        judge(LOG_HOOK, runtime),
        judge(&LOG_HOOK.replace("/tmp/", "/outside/"), runtime),
        judge("trap \"$handler\" DEBUG\necho fixture", runtime),
        judge(
            &LOG_HOOK.replace("echo fixture", "for item in one two; do echo fixture; done"),
            runtime,
        ),
        judge(
            "trap 'printf -v fixture_var %s marker' DEBUG\necho fixture",
            runtime,
        ),
        judge(LOG_HOOK, ShellRuntimeCapabilities::persistent_shell()),
    ] {
        assert_eq!(result.decision, Decision::NeedApproval);
        assert!(
            result
                .decision_trace
                .decision_proposals
                .iter()
                .any(|proposal| { proposal.rule_id == RuleId::StateControl }),
            "{:?}",
            result.reasons
        );
    }
}
