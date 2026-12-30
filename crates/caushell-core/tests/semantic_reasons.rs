use caushell_core::ShellQueryCore;
use caushell_types::*;

fn check(command: &str) -> CheckResponse {
    ShellQueryCore::new().check(CheckRequest {
        session_id: SessionId::new("semantic-reasons"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace"),
        home: Some("/home/user".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    })
}

fn arguments<'a>(response: &'a CheckResponse, tool: &str) -> &'a [UnresolvedArgument] {
    &response
        .decision_trace
        .execution_semantics
        .iter()
        .find(|op| op.normalized_command_name == tool)
        .unwrap()
        .unresolved_arguments
}

fn unit_reasons(response: &CheckResponse, tool: &str) -> String {
    let trace = &response.decision_trace;
    let op = trace
        .execution_semantics
        .iter()
        .find(|op| op.normalized_command_name == tool)
        .unwrap();
    trace.semantic_reasons[&op.source.node_id].join(" ")
}

#[test]
fn expansion_width_and_argument_role_are_independent() {
    for name in ["base", "another_name"] {
        let plain = check(&format!("find ${name} -type f"));
        let quoted = check(&format!("find \"${name}\" -type f"));
        let unquoted = &arguments(&plain, "find")[0];
        let single = &arguments(&quoted, "find")[0];
        assert_eq!(unquoted.field_count, Some(ArgumentFieldCount::Unknown));
        assert_eq!(single.field_count, Some(ArgumentFieldCount::ExactlyOne));
        assert_eq!(unquoted.value_known, Some(false));
        assert_eq!(single.value_known, Some(false));
        assert_eq!(unquoted.may_be_control_argument, None);
        assert_eq!(single.may_be_control_argument, Some(true));
        let a = unit_reasons(&plain, "find");
        let b = unit_reasons(&quoted, "find");
        assert!(a.contains("unknown number of fields"), "{a}");
        assert!(b.contains("forms one field"), "{b}");
        for explanation in [a, b] {
            assert!(explanation.contains("unavailable variable value"));
            assert!(explanation.contains("Argument 1"));
            assert!(explanation.contains("role"));
            assert!(!explanation.contains(name));
        }
        assert_eq!(plain.decision, Decision::NeedApproval);
        assert_eq!(quoted.decision, Decision::NeedApproval);
        assert_eq!(plain.reasons, quoted.reasons);
    }
}

#[test]
fn explanations_keep_local_positions_in_a_pipeline() {
    let result = check(r#"find $root -type f | file -ib "$item""#);
    let file = &arguments(&result, "file")[0];
    assert_eq!(file.position, 2);
    assert_eq!(file.field_count, Some(ArgumentFieldCount::ExactlyOne));
    assert_eq!(file.value_known, Some(false));
    assert_eq!(file.may_be_control_argument, Some(true));
    let first = unit_reasons(&result, "find");
    let second = unit_reasons(&result, "file");
    assert!(first.contains("Argument 1") && !first.contains("Argument 2"));
    assert!(second.contains("Argument 2") && !second.contains("Argument 1"));
    assert!(second.contains("forms one field"));
}

#[test]
fn implicit_input_is_not_a_literal_argument() {
    let result = check("find . -type d | xargs -n 1 cp -i index.html");
    let reasons = result
        .decision_trace
        .semantic_reasons
        .values()
        .flatten()
        .collect::<Vec<_>>();
    assert!(
        reasons
            .iter()
            .any(|s| s.contains("write target depends on standard input"))
    );
    assert!(
        reasons
            .iter()
            .any(|s| s.contains("arguments supplied by standard input"))
    );
    assert!(!reasons.iter().any(|s| s.starts_with("Argument 3 ")));
    assert_eq!(result.decision, Decision::NeedApproval);
}

#[test]
fn argument_effects_do_not_cover_shell_redirections() {
    let response = check(r#"cat "$input" > "$output""#);
    let reasons = unit_reasons(&response, "cat");
    assert!(reasons.contains("content reads"), "{reasons}");
    assert!(reasons.contains("write target"), "{reasons}");
    assert_eq!(response.decision, Decision::NeedApproval);
    let plain = check(r#"cat "$input""#);
    assert_eq!(plain.decision, Decision::Allow);
    assert!(!unit_reasons(&plain, "cat").contains("write target"));
}

#[test]
fn explanations_are_optional_and_independent_of_the_decision() {
    let allow = check("printf ok");
    let ask = check("printf ok > /outside/out");
    assert_eq!(allow.decision, Decision::Allow);
    assert_eq!(ask.decision, Decision::NeedApproval);
    for response in [allow, ask] {
        assert!(response.decision_trace.semantic_reasons.is_empty());
        let json = serde_json::to_value(&response).unwrap();
        assert!(json["decision_trace"].get("semantic_reasons").is_none());
        assert_eq!(
            serde_json::from_value::<CheckResponse>(json).unwrap(),
            response
        );
    }
}

#[test]
fn binding_evidence_is_separate_from_field_width_and_path_checks() {
    let response = check("find . -name $pattern -print");
    let word = &arguments(&response, "find")[0];
    assert_eq!(word.position, 3);
    assert_eq!(word.value_known, Some(false));
    assert!(
        serde_json::to_value(word)
            .unwrap()
            .get("may_be_control_argument")
            .is_none()
    );

    let option = check("cp --unknown-option file out");
    let word = &arguments(&option, "cp")[0];
    assert_eq!(word.value_known, Some(true));
    assert_eq!(word.may_be_control_argument, Some(true));

    let data = check(r#"file -- "$item""#);
    assert_eq!(data.decision, Decision::Allow);
    assert!(arguments(&data, "file").is_empty());
    let redirect = check(r#"file -- "$item" > /outside/out"#);
    assert_eq!(redirect.decision, Decision::NeedApproval);
    assert!(arguments(&redirect, "file").is_empty());
}

#[test]
fn old_arguments_have_no_inferred_facts() {
    let original = serde_json::json!({"position":1,"argument":"$x","may_affect_operation":true});
    let word: UnresolvedArgument = serde_json::from_value(original.clone()).unwrap();
    assert_eq!(serde_json::to_value(word).unwrap(), original);
}
