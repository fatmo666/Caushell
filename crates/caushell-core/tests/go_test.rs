use caushell_core::ShellQueryCore;
use caushell_types::{
    CheckRequest, CommandSequenceNo, Decision, PathTargetOperation, RuleId, RuntimeMetadata,
    SessionId, ShellKind, ShellRuntimeCapabilities, ShellStateSnapshot,
};

fn judge(command: &str) -> caushell_types::CheckResponse {
    let mut core = ShellQueryCore::new();
    core.check(CheckRequest {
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
    })
}

fn check(command: &str, expected: Decision, rule: Option<RuleId>) {
    let response = judge(command);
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

#[test]
fn test_outputs_from_go_flags_use_the_same_paths_and_precedence_as_cli() {
    let written = |command| {
        let result = judge(command);
        let writes: Vec<_> = result
            .decision_trace
            .path_targets
            .into_iter()
            .filter(|fact| fact.operation == PathTargetOperation::Write)
            .filter_map(|fact| fact.lexical.concrete_path().map(str::to_owned))
            .collect();
        (result.decision, writes)
    };
    assert_eq!(
        written("GOFLAGS='-coverprofile=from-env.out' go test ./pkg"),
        (
            Decision::Allow,
            vec!["/workspace/project/from-env.out".into()]
        ),
    );
    assert_eq!(
        written(
            "GOFLAGS='-coverprofile=/outside/report.out' go test -coverprofile=local.out ./pkg"
        ),
        (Decision::Allow, vec!["/workspace/project/local.out".into()]),
    );
    assert_eq!(
        written("GOFLAGS='-coverprofile=/outside/report.out' go test ./pkg"),
        (Decision::NeedApproval, vec!["/outside/report.out".into()]),
    );
    assert_eq!(
        written("go test -c ./pkg"),
        (Decision::Allow, vec!["/workspace/project/pkg.test".into()]),
    );
    assert_eq!(
        written("GOFLAGS=-c go test -c=false ./pkg"),
        (Decision::Allow, Vec::new())
    );
}

#[test]
fn vet_fixes_follow_native_boolean_option_precedence() {
    for command in [
        "go vet ./...",
        "go vet -fix=false ./...",
        "go vet -fix --fix=0 ./...",
        "go vet -fix -diff ./...",
        "go vet -json -fix ./...",
        "go vet -n -fix ./...",
        "GOFLAGS='-fix -n' go vet ./...",
        "GOFLAGS=-n=false go vet -fix -n ./...",
        "GOFLAGS='-fix -json' go vet ./...",
        "GOFLAGS='-fix -diff' go vet ./...",
        "GOFLAGS=-fix=false go vet ./...",
        "GOFLAGS='-fix=true -fix=F' go vet ./...",
        "GOFLAGS=-fix go vet --fix=False ./...",
    ] {
        check(command, Decision::Allow, None);
    }
    for command in [
        "go vet -fix ./...",
        "go vet -fix=false --fix=T ./...",
        "GOFLAGS=-fix=true go vet ./...",
        "GOFLAGS=-fix=false go vet -fix ./...",
        "go vet -fix -diff -diff=false ./...",
        "GOFLAGS='-fix -json' go vet -json=false ./...",
        "go vet -fix -n -n=false ./...",
        "GOFLAGS='-fix -n' go vet -n=false ./...",
    ] {
        let response = judge(command);
        assert_eq!(response.decision, Decision::NeedApproval, "{command}");
        assert!(
            response.reasons.iter().any(|reason| reason.contains("go vet can rewrite source files")),
            "{command}: {:?}", response.reasons
        );
    }
    check(
        "GOFLAGS=-fix=false go vet ./... > /outside/results.txt",
        Decision::NeedApproval,
        Some(RuleId::OutsideWorkspaceMutation),
    );
    check(
        "go vet -n -fix ./... > /outside/results.txt",
        Decision::NeedApproval,
        Some(RuleId::OutsideWorkspaceMutation),
    );
}
