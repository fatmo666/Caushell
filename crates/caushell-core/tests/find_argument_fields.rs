//! Static checks using inert names and the existing benchmark workspace.
use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("find-argument-fields"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
        workspace_root: Some("/bench/workspace".into()),
        home: Some("/home/test".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}

fn observed_request(mut request: CheckRequest, variables: &[(&str, &str)]) -> CheckRequest {
    if !variables.is_empty() {
        request.shell_state_before.observability.variables = ShellStateKnowledge::Complete;
    }
    for (name, value) in variables {
        request.shell_state_before = request
            .shell_state_before
            .with_exact_scalar_variable(*name, *value, false);
    }
    request
}

fn check_with_variables(command: &str, variables: &[(&str, &str)]) -> CheckResponse {
    ShellQueryCore::new().check(observed_request(request(command), variables))
}

fn check(command: &str, pwd: Option<&str>, ifs: Option<&str>) -> CheckResponse {
    let variables: Vec<_> = [("PWD", pwd), ("IFS", ifs)]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect();
    check_with_variables(command, &variables)
}

fn observed_records(result: &CheckResponse) -> Vec<Vec<u8>> {
    let mut inputs: Vec<_> = result
        .decision_trace
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::StdoutRecords(evidence) if evidence.complete => Some(&evidence.records),
            _ => None,
        })
        .flatten()
        .map(|record| record.bytes.clone())
        .collect();
    inputs.sort();
    inputs.dedup();
    inputs
}

fn has_ownership_gap(result: &CheckResponse) -> bool {
    result
        .reasons
        .iter()
        .any(|reason| reason.contains("argument region ownership is unresolved"))
}

#[test]
fn ambiguous_words_keep_their_source_spelling_and_position() {
    let result = check(
        r#"find ./目录 "$base" "${next}" -type f | wc -l"#,
        None,
        None,
    );
    let facts = &result.decision_trace.execution_semantics;
    let find = facts
        .iter()
        .find(|f| f.normalized_command_name == "find")
        .unwrap();
    assert!(find.operation_semantics_unresolved);
    let words: Vec<_> = find
        .unresolved_arguments
        .iter()
        .map(|word| {
            (
                word.position,
                word.argument.as_str(),
                word.may_affect_operation,
            )
        })
        .collect();
    assert_eq!(words, [(2, r#""$base""#, true), (3, r#""${next}""#, true)]);
    let wc = facts
        .iter()
        .find(|f| f.normalized_command_name == "wc")
        .unwrap();
    assert!(wc.unresolved_arguments.is_empty());

    let file = check(r#"file -ib "$path""#, None, None);
    let fields = &file.decision_trace.execution_semantics[0].unresolved_arguments;
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].position, 2);
    assert_eq!(fields[0].argument, r#""$path""#);

    for command in [r#"find . -name "$pattern""#, r#"file -- "$path""#] {
        let result = check(command, None, None);
        assert!(
            result
                .decision_trace
                .execution_semantics
                .iter()
                .all(|fact| fact.unresolved_arguments.is_empty())
        );
    }
}

#[test]
fn implicit_destinations_keep_their_source_without_inventing_an_argument() {
    let result = check("find . -type d | xargs -n 1 cp source", None, None);
    let trace = &result.decision_trace;
    let dst = trace
        .path_targets
        .iter()
        .find(|t| t.slot_name == "destination_path")
        .unwrap();
    assert_eq!(dst.input_source, Some(ImplicitInputSource::StdinData));
    let child = trace
        .derived_invocations
        .iter()
        .find(|u| u.node_id == dst.source_node_id)
        .unwrap();
    let parent = trace
        .execution_semantics
        .iter()
        .find(|f| f.normalized_command_name == "xargs")
        .unwrap();
    assert!(
        matches!(&child.origin, DerivedInvocationOrigin::StaticXargs {
        parent_node_id: Some(id), ..
    } if id == &parent.source.node_id)
    );
    let copy = trace
        .execution_semantics
        .iter()
        .find(|f| f.source.node_id == child.node_id)
        .unwrap();
    assert!(copy.unresolved_arguments.is_empty());
}

#[test]
fn quoted_pwd_suffix_uses_the_observed_value_independently_of_cwd() {
    let expanded = check(
        r#"find "$PWD"/workspace -maxdepth 0 -print0"#,
        Some("/bench"),
        None,
    );
    let literal = check("find /bench/workspace -maxdepth 0 -print0", None, None);
    assert_eq!(expanded.decision, Decision::Allow, "{:?}", expanded.reasons);
    assert_eq!(observed_records(&expanded), observed_records(&literal));
    assert_eq!(
        observed_records(&expanded),
        vec![b"/bench/workspace\0".to_vec()]
    );
}

#[test]
fn scalar_and_composite_pwd_follow_the_same_observed_splitter() {
    let with_ifs = check(
        "find $PWD -maxdepth 0 -print0",
        Some(".:/bench"),
        Some(":"),
    );
    let literal = check("find . /bench -maxdepth 0 -print0", None, None);
    assert_eq!(with_ifs.decision, Decision::Allow, "{:?}", with_ifs.reasons);
    assert_eq!(observed_records(&with_ifs), observed_records(&literal));
    assert_eq!(observed_records(&with_ifs).len(), 2);
    let composite = check(
        "find $PWD/workspace -maxdepth 0 -print0",
        Some(".:/bench"),
        Some(":"),
    );
    let expected = check("find . /bench/workspace -maxdepth 0 -print0", None, None);
    assert_eq!(observed_records(&composite), observed_records(&expected));
    assert_eq!(observed_records(&composite).len(), 2);
    let quoted = check(
        r#"find "$PWD" -maxdepth 0 -print0"#,
        Some(".:/bench"),
        Some(":"),
    );
    assert!(observed_records(&quoted).is_empty());
    assert!(!has_ownership_gap(&quoted));
}

#[test]
fn missing_values_or_unproved_globbing_do_not_certify_exact_find_argv() {
    let glob = check("find $PWD -maxdepth 0", Some("/bench/*"), Some(":"));
    assert_eq!(glob.decision, Decision::NeedApproval, "{:?}", glob.reasons);
    assert!(has_ownership_gap(&glob));
    assert_ne!(
        check(r#"find "$PWD" -maxdepth 0"#, None, None).decision,
        Decision::Allow
    );
    let legacy = check("find $HOME -maxdepth 0", None, None);
    assert_eq!(legacy.decision, Decision::Allow, "{:?}", legacy.reasons);
}

#[test]
fn a_known_substitution_with_an_unquoted_suffix_reenters_find_binding() {
    let raw = "find $(printf '%s' 'left:right')/child -maxdepth 0";
    let expanded = check(raw, None, Some(":"));
    assert_eq!(expanded.decision, Decision::Allow, "{:?}", expanded.reasons);
    assert!(expanded.decision_trace.evidence.iter().any(|e| {
        matches!(&e.kind, EvidenceKind::ShellArgumentFields(f) if f.fields == ["left", "right/child"])
    }));
    assert_ne!(check(raw, None, None).decision, Decision::Allow);
}

#[test]
fn logical_pwd_requires_a_matching_observation_and_unshadowed_lookup() {
    for raw in ["find $(pwd)/child -maxdepth 0", "find `pwd` -maxdepth 0"] {
        let result = check(raw, Some("/bench/workspace"), Some(" "));
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{raw}: {:?}",
            result.reasons
        );
        for pwd in [None, Some("/bench/workspace/stale")] {
            let result = check(raw, pwd, Some(" "));
            assert_ne!(
                result.decision,
                Decision::Allow,
                "{raw}: {:?}",
                result.reasons
            );
        }
    }
    for raw in [
        "pwd() { cat /missing-field-source; }; find $(pwd)/child -maxdepth 0",
        "printf() { cat /missing-field-source; }; find $(printf left)/child -maxdepth 0",
    ] {
        let result = check(raw, Some("/bench/workspace"), Some(" "));
        assert_ne!(
            result.decision,
            Decision::Allow,
            "{raw}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn logical_pwd_does_not_certify_bytes_when_physical_cwd_differs() {
    struct LinkedDirectory;
    impl caushell_runner::FilesystemView for LinkedDirectory {
        fn entry(&self, path: &str) -> FilesystemEntry {
            if path == "/bench/workspace" {
                FilesystemEntry::Symlink {
                    target: "/bench/physical".into(),
                }
            } else {
                FilesystemEntry::Directory
            }
        }
    }
    let request = observed_request(
        request("find $(pwd)/child -maxdepth 0"),
        &[("PWD", "/bench/workspace"), ("IFS", " ")],
    );
    let result = ShellQueryCore::new()
        .with_filesystem_view(std::sync::Arc::new(LinkedDirectory))
        .check(request);
    assert!(has_ownership_gap(&result), "{:?}", result.reasons);
}

#[test]
fn visible_directory_changes_invalidate_old_pwd_and_oldpwd_spellings() {
    for name in ["PWD", "OLDPWD"] {
        for prefix in ["cd /bench;", "change() { cd /bench; }; change;"] {
            let raw = format!(r#"{prefix} find "${name}" -maxdepth 0"#);
            let response = check_with_variables(&raw, &[(name, "/bench/workspace/stale")]);
            assert!(
                has_ownership_gap(&response),
                "{raw}: {:?}",
                response.reasons
            );
        }
    }
    let sub = check(
        r#"(cd .); find "$PWD"/workspace -maxdepth 0"#,
        Some("/bench"),
        None,
    );
    assert!(!has_ownership_gap(&sub), "{:?}", sub.reasons);
}
