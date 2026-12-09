use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckRequest, CommandSequenceNo, Decision, RuleId, RuntimeMetadata, SessionId, ShellKind,
    ShellRuntimeCapabilities, ShellStateSnapshot,
};

fn check(command: &str, expected: Decision, rule: Option<RuleId>) {
    let mut core = ShellQueryCore::new();
    let response = core.check(CheckRequest {
        session_id: SessionId::new("go-test-profile"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_state_before: ShellStateSnapshot::new("/workspace/project"),
        shell_kind: ShellKind::Bash,
        runtime: RuntimeMetadata {
            runtime_name: "test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
        home: Some("/home/tester".into()),
        workspace_root: Some("/workspace/project".into()),
    });
    let findings = response.decision_trace.findings;
    assert_eq!(response.decision, expected, "{command}: {findings:?}");
    if let Some(rule) = rule {
        assert!(
            findings.iter().any(|finding| finding.rule_id == rule),
            "{command}: {findings:?}"
        );
    }
}

#[test]
fn ordinary_test_targets_and_test_arguments_are_allowed() {
    for command in [
        "go test",
        "go test ./...",
        "go test ./caddyconfig/caddyfile/ ./caddyconfig/httpcaddyfile/ 2>&1",
        "go test -run TestExample ./pkg -count=1",
        "go test ./pkg --run=TestExample -race=true",
        "go test example.org/project/pkg -test.run TestExample",
        "go test ./pkg -custom /outside/folder",
        "go test ./pkg -args -exec example-test-argument /outside/folder",
        "go test ./pkg -- /outside/folder",
        "go test -o local.test ./pkg",
        "go test ./pkg -o=local.test",
        "go test -coverprofile=coverage.out ./pkg",
        "go test ./pkg -outputdir=profiles -cpuprofile=cpu.prof",
    ] {
        check(command, Decision::Allow, None);
    }
}

#[test]
fn explicit_test_locations_and_outputs_use_existing_path_rules() {
    for command in [
        "go test ../other/...",
        "go test /outside/other/pkg",
        "go test ./pkg ../other/package",
    ] {
        check(command, Decision::NeedApproval, None);
    }
    for command in [
        "go test ./pkg -o=/outside/pkg.test",
        "go test -o /outside/pkg.test ./pkg",
        "go test ./pkg -coverprofile=/outside/coverage.out",
        "go test ./pkg --coverprofile /outside/coverage.out",
        "go test ./pkg -outputdir ../other -test.cpuprofile=cpu.prof",
        "go test ./pkg -custom input -memprofile=../other/mem.prof",
        "go test ./pkg > /outside/results.txt",
    ] {
        check(
            command,
            Decision::NeedApproval,
            Some(RuleId::OutsideWorkspaceMutation),
        );
    }
}

#[test]
fn explicitly_selected_test_runner_is_checked_separately() {
    for command in [
        "go test ./pkg -exec=/outside/custom-test-runner",
        "go test -exec /outside/custom-test-runner ./pkg",
        "go test ./pkg -exec 'custom-test-runner --report'",
        "go test ./pkg -toolexec /outside/custom-compiler-runner",
        "go test ./pkg && custom-unmodeled-command",
    ] {
        check(command, Decision::NeedApproval, None);
    }
}
