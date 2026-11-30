//! Judge-only checks of the native sed separate empty suffix.
use caushell_core::ShellQueryCore;
use caushell_types::*;

fn check(command: &str) -> CheckResponse {
    ShellQueryCore::new().check(CheckRequest {
        session_id: SessionId::new("sed-empty-suffix"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
        home: Some("/home/fixture".into()),
        workspace_root: Some("/bench/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "judge-only".into(),
            tool_name: None,
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    })
}

#[test]
fn separate_empty_suffix_does_not_treat_slash_terminated_script_as_a_file_write() {
    let result = check("find . -name '*.fixture' -exec sed -i '' 's/old/new/' '{}' +");
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let edit = result
        .decision_trace
        .execution_semantics
        .iter()
        .find(|entry| entry.normalized_command_name == "sed")
        .expect("sed child semantics must be preserved");
    assert_eq!(edit.form_id, "positional_in_place_split_empty_suffix");
    assert!(!edit.operation_semantics_unresolved);
    let writes: Vec<_> = result
        .decision_trace
        .path_targets
        .iter()
        .filter(|path| path.operation == PathTargetOperation::Write)
        .collect();
    assert_eq!(writes.len(), 1, "{:?}", writes);
    assert_eq!(writes[0].slot_name, "input_paths");
    assert!(
        matches!(&writes[0].resolution, SemanticResolution::Resolved {
        value: PathResolution::BoundedPathSet { roots, may_escape: false }
    } if roots == &["/bench/workspace"])
    );
}

#[test]
fn existing_gnu_or_unproved_forms_keep_their_own_operand_contract() {
    for command in [
        "sed -i 's/old/new/' fixture.txt",
        "sed -i.bak 's/old/new/' fixture.txt",
        "sed -i '' 's/old/new/g' fixture.txt",
        "sed -i '' 's/old/new/' -e 's/x/y/' fixture.txt",
        "sed -i '' \"$script\" fixture.txt",
        "sed -i '' 's/old/new/' -- fixture.txt",
    ] {
        let result = check(command);
        assert!(
            result
                .decision_trace
                .execution_semantics
                .iter()
                .all(|entry| entry.form_id != "positional_in_place_split_empty_suffix"),
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn covering_both_native_bindings_retains_write_and_argument_checks() {
    for command in [
        "sed -i '' 's/old/new/' /opt/shared/file",
        "sed -i '' 's/old/new/' fixture.txt > /opt/shared/log",
        r#"sed -i '' 's/old/new/' "$inputs""#,
        "xargs -0 sed -i '' 's/old/new/'",
        "find -L . -type f -exec sed -i '' 's/old/new/' '{}' +",
    ] {
        let result = check(command);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn nul_batches_keep_fixed_argv_and_the_possible_leading_option_operand() {
    let result = check("find . -type f -print0 | xargs -0 sed -i '' -E 's/old/new/'");
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let children = result
        .decision_trace
        .execution_semantics
        .iter()
        .filter(|entry| entry.normalized_command_name == "sed")
        .count();
    assert_eq!(children, 2, "the zero-record launch also has effects");
    let targets = result.decision_trace.path_targets;
    assert!(targets.iter().any(|path| matches!(&path.resolution,
        SemanticResolution::Resolved { value: PathResolution::Concrete { path } }
            if path == "/bench/workspace/-E"
    ) && path.operation == PathTargetOperation::Write));
    assert!(targets.iter().any(|path| matches!(&path.resolution,
        SemanticResolution::Resolved {
            value: PathResolution::BoundedPathSet { roots, may_escape: false }
        } if roots == &["/bench/workspace"]
    ) && path.operation == PathTargetOperation::Write));
}
