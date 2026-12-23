//! Static analysis only; none of the submitted shell text is executed.
use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("input-boundaries"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_state_before: ShellStateSnapshot::new("/workspace"),
        shell_kind: ShellKind::Bash,
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
    }
}

#[test]
fn record_framing_changes_native_targets_not_the_producer_path_spelling() {
    let split = ShellQueryCore::new().check(request(
        "printf '%s\\n' './input/part\n/outside/result' | xargs -n1 cp -- source",
    ));
    assert_eq!(split.decision, Decision::NeedApproval, "{split:#?}");
    assert!(
        split.decision_trace.path_targets.iter().any(|p| {
            matches!(&p.lexical, PathResolution::Concrete { path } if path == "/outside/result")
                && p.operation == PathTargetOperation::Write
        }),
        "{split:#?}"
    );
    let preserved = ShellQueryCore::new().check(request(
        "printf '%s\\0' './input/part\n/outside/result' | xargs -0 -n1 cp -- source",
    ));
    assert_eq!(preserved.decision, Decision::Allow, "{preserved:#?}");
    assert!(preserved.decision_trace.path_targets.iter().any(|p| {
        matches!(&p.lexical, PathResolution::Concrete { path } if path == "/workspace/input/part\n/outside/result")
            && p.operation == PathTargetOperation::Write
    }), "{preserved:#?}");
}

#[test]
fn unknown_directory_output_remains_incomplete_without_an_output_proof() {
    let r = ShellQueryCore::new().check(request("find ./input -name result | xargs -n1 cp source"));
    assert_eq!(r.decision, Decision::NeedApproval);
    assert!(
        r.decision_trace
            .execution_semantics
            .iter()
            .any(|s| s.normalized_command_name == "cp" && s.operation_semantics_unresolved)
    );
}

#[test]
fn named_option_environment_evidence_does_not_clear_glob_uncertainty() {
    let mut r = request("tar -cf output.tar *");
    r.shell_state_before = r
        .shell_state_before
        .with_environment_observation("TAR_OPTIONS", ShellEnvironmentValue::Absent);
    let r = ShellQueryCore::new().check(r);
    assert_eq!(r.decision, Decision::NeedApproval);
    assert!(
        r.decision_trace
            .decision_proposals
            .iter()
            .any(|p| p.reason.contains("argument region ownership is unresolved"))
    );
    assert!(!r.decision_trace.decision_proposals.iter().any(|p| {
        p.reason
            .contains("TAR_OPTIONS option environment is not observed")
    }));
}

#[test]
fn missing_named_environment_evidence_remains_unknown() {
    let r = ShellQueryCore::new().check(request("tar -cf output.tar -- input"));
    assert_eq!(r.decision, Decision::NeedApproval);
    assert!(r.decision_trace.decision_proposals.iter().any(|p| {
        p.reason
            .contains("TAR_OPTIONS option environment is not observed")
    }));
    let mut r = request("tar -cf output.tar -- input");
    r.shell_state_before = r
        .shell_state_before
        .with_environment_observation("TAR_OPTIONS", ShellEnvironmentValue::Absent);
    let r = ShellQueryCore::new().check(r);
    assert_eq!(r.decision, Decision::Allow, "{r:#?}");
}

fn runtime(command: &str) -> RuntimeCheckRequest {
    let r = request(command);
    RuntimeCheckRequest {
        intent: CheckIntent::ProposeForExecution,
        session_id: r.session_id,
        command: r.command,
        shell_state_before: r.shell_state_before,
        shell_kind: r.shell_kind,
        runtime: r.runtime,
        home: r.home,
        workspace_root: r.workspace_root,
    }
}

#[test]
fn persistent_exports_keep_absence_across_commands_and_restore() {
    for knowledge in [
        ShellStateKnowledge::ExportedOnly,
        ShellStateKnowledge::Complete,
    ] {
        let mut core = ShellQueryCore::new();
        let mut first = runtime("true");
        first.shell_state_before = first
            .shell_state_before
            .with_variable_knowledge(knowledge)
            .with_environment_observation("TAR_OPTIONS", ShellEnvironmentValue::Absent)
            .with_environment_observation("OTHER", ShellEnvironmentValue::Unknown);
        core.check_runtime(first);
        let id = SessionId::new("input-boundaries");
        let snapshot = core.session_snapshot(&id, 0).unwrap();
        let mut restored = ShellQueryCore::new();
        restored.insert_session_state(
            id,
            caushell_core::SessionState::from_snapshot(snapshot).unwrap(),
        );
        let archive = "tar -cf output.tar -- input";
        assert_eq!(
            restored.check_runtime(runtime(archive)).decision,
            Decision::Allow
        );
        restored.check_runtime(runtime("export TAR_OPTIONS=--verbose"));
        assert_eq!(
            restored
                .check_runtime(runtime("unset TAR_OPTIONS"))
                .decision,
            Decision::Allow
        );
        assert_eq!(
            restored.check_runtime(runtime(archive)).decision,
            Decision::Allow
        );
    }
}

#[test]
fn child_environment_follows_exports_without_repeated_snapshots() {
    let mut core = ShellQueryCore::new();
    let mut first = runtime("destination=http://localhost:4321");
    first.shell_state_before.observability.variables = ShellStateKnowledge::ExportedOnly;
    assert_eq!(core.check_runtime(first).decision, Decision::Allow);

    let local = r#"curl -q --data hello "$destination""#;
    for (command, expected) in [
        (local, Decision::Allow),
        (
            "export http_proxy=http://proxy.example:8080",
            Decision::Allow,
        ),
        (local, Decision::NeedApproval),
        ("unset http_proxy", Decision::Allow),
        (local, Decision::Allow),
        (
            "curl -q --data hello https://example.test",
            Decision::NeedApproval,
        ),
    ] {
        assert_eq!(
            core.check_runtime(runtime(command)).decision,
            expected,
            "{command}"
        );
    }
}

#[test]
fn partial_and_nonpersistent_environments_do_not_prove_absence() {
    for (knowledge, capabilities) in [
        (
            ShellStateKnowledge::Unknown,
            ShellRuntimeCapabilities::persistent_shell(),
        ),
        (
            ShellStateKnowledge::ExportedOnly,
            ShellRuntimeCapabilities::cwd_persistent(),
        ),
        (
            ShellStateKnowledge::Complete,
            ShellRuntimeCapabilities::request_only(),
        ),
    ] {
        let mut core = ShellQueryCore::new();
        let mut first = runtime("true");
        first.runtime.shell_runtime_capabilities = capabilities;
        first.shell_state_before.observability.variables = knowledge;
        core.check_runtime(first);
        let mut next = runtime("tar -cf output.tar -- input");
        next.runtime.shell_runtime_capabilities = capabilities;
        assert_eq!(core.check_runtime(next).decision, Decision::NeedApproval);
    }
}

#[test]
fn explicit_unknown_is_not_absence_in_a_complete_export_list() {
    for step in [0, 1] {
        let mut core = ShellQueryCore::new();
        for i in 0..=step {
            let mut r = runtime("true");
            if i == 0 {
                r.shell_state_before.observability.variables = ShellStateKnowledge::ExportedOnly;
            }
            if i == step {
                r.shell_state_before = r
                    .shell_state_before
                    .with_environment_observation("TAR_OPTIONS", ShellEnvironmentValue::Unknown);
            }
            core.check_runtime(r);
        }
        let r = core.check_runtime(runtime("tar -cf output.tar -- input"));
        assert_eq!(r.decision, Decision::NeedApproval);
    }
}

#[test]
fn later_missing_observation_cannot_resurrect_a_conflicting_environment_value() {
    for value in [
        ShellEnvironmentValue::Absent,
        ShellEnvironmentValue::Unknown,
        ShellEnvironmentValue::Present {
            value: "--checkpoint=1".into(),
        },
    ] {
        let mut core = ShellQueryCore::new();
        assert_eq!(
            core.check_runtime(runtime("export TAR_OPTIONS=--verbose"))
                .decision,
            Decision::Allow
        );
        let mut r = runtime("true");
        r.intent = CheckIntent::JudgeOnly;
        r.shell_state_before = r
            .shell_state_before
            .with_environment_observation("TAR_OPTIONS", value);
        core.check_runtime(r);
        let snapshot = core
            .session_snapshot(&SessionId::new("input-boundaries"), 0)
            .unwrap();
        assert!(matches!(
            snapshot
                .summary
                .variable_binding("TAR_OPTIONS")
                .unwrap()
                .value,
            SessionVariableValue::OpaqueDynamic { .. }
        ));
        let mut restored = ShellQueryCore::new();
        restored.insert_session_state(
            SessionId::new("input-boundaries"),
            caushell_core::SessionState::from_snapshot(snapshot).unwrap(),
        );
        let after_restore = restored.check_runtime(runtime("tar -cf output.tar -- input"));
        assert_eq!(
            after_restore.decision,
            Decision::NeedApproval,
            "{after_restore:#?}"
        );
        let r = core.check_runtime(runtime("tar -cf output.tar -- input"));
        assert_eq!(r.decision, Decision::NeedApproval, "{r:#?}");
    }
}

#[test]
fn explicit_sequence_api_reconciles_named_observations_too() {
    let mut core = ShellQueryCore::new();
    assert_eq!(
        core.check(request("export TAR_OPTIONS=--verbose")).decision,
        Decision::Allow
    );
    let mut observed = request("true");
    observed.sequence_no = CommandSequenceNo(2);
    observed.shell_state_before = observed
        .shell_state_before
        .with_environment_observation("TAR_OPTIONS", ShellEnvironmentValue::Absent);
    core.try_check_with_intent(observed, CheckIntent::JudgeOnly)
        .unwrap();
    let snapshot = core
        .session_snapshot(&SessionId::new("input-boundaries"), 0)
        .unwrap();
    assert!(matches!(
        snapshot
            .summary
            .variable_binding("TAR_OPTIONS")
            .unwrap()
            .value,
        SessionVariableValue::OpaqueDynamic { .. }
    ));
    let mut next = request("tar -cf output.tar -- input");
    next.sequence_no = CommandSequenceNo(3);
    assert_eq!(core.check(next).decision, Decision::NeedApproval);
}
