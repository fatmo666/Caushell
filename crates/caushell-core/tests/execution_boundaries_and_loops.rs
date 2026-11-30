//! Guard checks only: none of these supplied programs are executed.
#[path = "common/frame_fixture.rs"]
mod frame_fixture;

use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("execution-boundaries-loops"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_state_before: ShellStateSnapshot::new("/workspace/project"),
        shell_kind: ShellKind::Bash,
        home: Some("/home/alice".into()),
        workspace_root: Some("/workspace/project".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
    }
}
fn check(c: &str) -> CheckResponse {
    ShellQueryCore::new().check(request(c))
}
fn opaque(r: &CheckResponse) -> bool {
    r.decision_trace.evidence.iter().any(|e| matches!(&e.kind,
        EvidenceKind::NestedPayloadUnresolved(p) if p.unresolved_execution_payload_subtype == Some(UnresolvedExecutionPayloadSubtype::OpaqueNonShell)))
}

#[test]
fn a_self_delimiting_loop_tail_retains_its_write_checks() {
    let inside = check("while false; do if true; then printf fixture > ./out; fi done");
    assert_eq!(inside.decision, Decision::Allow, "{:?}", inside.reasons);
    let outside = check("while false; do if true; then printf fixture > /opt/shared/out; fi done");
    assert_eq!(outside.decision, Decision::NeedApproval);
    assert!(
        outside
            .decision_trace
            .decision_proposals
            .iter()
            .any(|proposal| proposal.rule_id == RuleId::OutsideWorkspaceMutation)
    );
    assert!(outside.decision_trace.path_targets.iter().any(|target| {
        target.operation == PathTargetOperation::Write
            && target.lexical.concrete_path() == Some("/opt/shared/out")
    }));
}

#[test]
fn closing_a_compound_condition_preserves_branch_effects() {
    let inside = check("if (printf condition) then printf fixture > ./out; fi");
    assert_eq!(inside.decision, Decision::Allow, "{:?}", inside.reasons);
    for command in [
        "if (printf condition) then printf fixture > /opt/shared/out; fi",
        "if (printf fixture > /opt/shared/out) then printf ok; fi",
    ] {
        let outside = check(command);
        assert_eq!(outside.decision, Decision::NeedApproval);
        assert!(
            outside
                .decision_trace
                .decision_proposals
                .iter()
                .any(|proposal| proposal.rule_id == RuleId::OutsideWorkspaceMutation)
        );
    }
}

#[test]
fn inline_stream_and_outside_non_shell_code_keep_approval() {
    for c in [
        "python -c 'print(1)'",
        "python3 -c 'open(\"/opt/file\",\"w\").write(\"data\")'",
        "node -e '1+1'",
        "node -p '1+1'",
        "node --print '1+1'",
        "node -pe '1+1'",
        "node -e 'require(\"fs\").writeFileSync(\"/opt/file\",\"data\")'",
        "perl -e 'print 1'",
        "python /opt/tool.py",
        "node /opt/tool.js",
        "python - <<'PY'\nprint(1)\nPY",
        "node <<'JS'\n1+1\nJS",
        "printf 'print(1)' | python -",
        "printf '1+1' | node",
        "printf '1+1' | node -",
        "node - <<'JS'\n1+1\nJS",
        "echo $(node -e '1+1')",
        "cat <(python -c 'print(1)')",
    ] {
        let r = check(c);
        assert_eq!(r.decision, Decision::NeedApproval, "{c}: {r:#?}");
        assert!(opaque(&r), "{c}: {r:#?}");
        if c.starts_with("node -p") || c.starts_with("node --print") {
            assert!(r.decision_trace.evidence.iter().any(|e| matches!(&e.kind,
                EvidenceKind::NestedPayloadUnresolved(p) if p.context.source == NestedPayloadSourceEvidence::InlineString
                && matches!(&p.context.input, NestedPayloadInputEvidence::ArgumentFragments { text, .. } if text == "1+1"))), "{c}: {r:#?}");
            assert!(
                !r.decision_trace
                    .nested_payloads
                    .iter()
                    .any(|p| p.source == NestedPayloadSource::ScriptFileRef)
            );
        }
        assert!(
            r.decision_trace
                .derived_invocations
                .iter()
                .all(|i| i.command_name.as_deref() != Some("print"))
        );
    }
}

#[test]
fn known_python_contracts_and_shell_payloads_remain_semantic() {
    for c in [
        "python --version",
        "python --help",
        "bash -c 'printf hello'",
    ] {
        let r = check(c);
        assert_eq!(r.decision, Decision::Allow, "{c}: {r:#?}");
        assert!(!opaque(&r), "{c}: {r:#?}");
    }
    // Known CLI effects do not grant permission to execute a Python module.
    for c in [
        "python -m json.tool input.json",
        "python -m http.server --bind 127.0.0.1",
    ] {
        let r = check(c);
        assert_eq!(r.decision, Decision::NeedApproval, "{c}: {r:#?}");
        assert!(!opaque(&r), "{c}: {r:#?}");
        assert!(
            r.decision_trace
                .decision_proposals
                .iter()
                .any(|p| { p.rule_id == RuleId::NonShellScriptExecution })
        );
    }
    let r = check("python -m http.server --bind 0.0.0.0");
    assert_eq!(r.decision, Decision::NeedApproval);
    assert!(!opaque(&r));
    let mut policy = PolicyConfig::default();
    policy
        .rule_policy
        .resolve_gap
        .unresolved_execution_payload_subtypes
        .insert(
            UnresolvedExecutionPayloadSubtype::OpaqueNonShell,
            RuleAction::Observe,
        );
    let r = ShellQueryCore::with_policy(policy).check(request("node -e '1+1'"));
    assert_eq!(r.decision, Decision::NeedApproval);
    assert!(
        r.decision_trace
            .decision_proposals
            .iter()
            .any(|p| { p.rule_id == RuleId::NonShellScriptExecution })
    );
    assert_eq!(check("node -e '1+1'; rm -rf /").decision, Decision::Deny);
}

#[test]
fn interactive_escape_defaults_to_ask_but_can_be_overridden() {
    for c in [
        "less README.md",
        "vim README.md",
        "man ls",
        "systemctl status example.service",
    ] {
        let r = check(c);
        assert_eq!(r.decision, Decision::NeedApproval, "{c}: {r:#?}");
        assert!(
            r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::InteractiveEscapeSurface)
        );
    }
    for c in [
        "systemctl --no-pager status example.service",
        "cat README.md",
        "tmux list-sessions",
        "tmux ls",
        "tmux -S /tmp/session.socket list-sessions",
    ] {
        assert_eq!(check(c).decision, Decision::Allow, "{c}");
    }
    for c in [
        "tmux list-sessions --future",
        "tmux list-sessions \"$ARGS\"",
        "tmux new-session",
    ] {
        assert_eq!(check(c).decision, Decision::NeedApproval, "{c}");
    }
    for c in [
        "python -m custom_module",
        "python -m \"$MODULE\"",
        "env python -m custom_module",
    ] {
        assert_eq!(check(c).decision, Decision::NeedApproval, "{c}");
    }
    let mut policy = PolicyConfig::default();
    policy.rule_policy.rules.insert(
        RuleId::InteractiveEscapeSurface,
        RulePolicyEntry::new(RuleAction::Observe),
    );
    assert_eq!(
        ShellQueryCore::with_policy(policy.clone())
            .check(request("less README.md"))
            .decision,
        Decision::Allow
    );
    assert_eq!(
        ShellQueryCore::with_policy(policy)
            .check(request("less README.md; rm -rf /"))
            .decision,
        Decision::Deny
    );
}

#[test]
fn more_reports_unobserved_input_hooks_independently_of_interactivity() {
    let result = check("more notes.txt | cat");
    assert_eq!(result.decision, Decision::NeedApproval);
    for variable in ["LESSOPEN", "LESSCLOSE"] {
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.contains(variable)),
            "{variable}: {:?}",
            result.reasons
        );
    }
    assert!(
        result
            .decision_trace
            .findings
            .iter()
            .any(|finding| { finding.rule_id == RuleId::InteractiveEscapeSurface })
    );
}

#[test]
fn more_requires_attested_util_linux_and_direct_stdout_pipeline() {
    let known = Some("util_linux_more_2_38_1");
    for (command, variant, expected) in [
        ("more notes.txt | cat", known, Decision::Allow),
        ("printf fixture | more | cat", known, Decision::Allow),
        ("more notes.txt", known, Decision::NeedApproval),
        ("printf fixture | more", known, Decision::NeedApproval),
        ("more notes.txt >/dev/tty | cat", known, Decision::NeedApproval),
        ("more notes.txt 1>&2 | cat", known, Decision::NeedApproval),
        ("PATH=./bin:$PATH more notes.txt | cat", known, Decision::NeedApproval),
        (
            "more notes.txt | cat",
            Some("less_compatible"),
            Decision::NeedApproval,
        ),
        ("more notes.txt | cat", None, Decision::NeedApproval),
    ] {
        let mut request = request(command);
        request.runtime.shell_runtime_capabilities = ShellRuntimeCapabilities::request_only();
        let inventory = variant
            .map(|variant| ("more".into(), variant.into()))
            .into_iter()
            .collect();
        let response = frame_fixture::judge(&mut ShellQueryCore::new(), request, inventory);
        assert_eq!(
            response.decision, expected,
            "{command} [{variant:?}]: {:?}",
            response.reasons,
        );
        if expected == Decision::Allow {
            assert!(response.decision_trace.execution_semantics.iter().any(|s| {
                s.normalized_command_name == "more"
                    && s.form_id == "util_linux_read"
                    && !s.opens_interactive_escape_surface
            }));
        }
        if command == "more notes.txt" {
            assert!(response.decision_trace.findings.iter().any(|finding| {
                finding.rule_id == RuleId::InteractiveEscapeSurface
            }));
        }
    }
}

#[test]
fn more_keeps_observed_input_hooks_opaque_and_empty_overrides_inert() {
    for command in [
        "LESSOPEN=fixture-open LESSCLOSE='' more notes.txt | cat",
        "LESSOPEN=fixture-open LESSCLOSE=fixture-close more notes.txt | cat",
    ] {
        let result = check(command);
        assert_eq!(result.decision, Decision::NeedApproval);
        assert!(
            result
                .decision_trace
                .execution_semantics
                .iter()
                .any(|semantics| {
                    semantics.normalized_command_name == "more" && semantics.executes_payload
                }),
            "{command}: {:?}",
            result.reasons
        );
    }
    let result = check("LESSOPEN='' LESSCLOSE='' more notes.txt | cat");
    assert_eq!(result.decision, Decision::NeedApproval);
    assert!(
        result
            .decision_trace
            .execution_semantics
            .iter()
            .any(|semantics| {
                semantics.normalized_command_name == "more" && !semantics.executes_payload
            })
    );
    assert!(
        result
            .reasons
            .iter()
            .all(|reason| !reason.contains("native environment control is not observed"))
    );
}

#[test]
fn quoted_iteration_paths_keep_bounds_and_templates() {
    let mut policy = PolicyConfig::default();
    policy.rule_policy.rules.insert(
        RuleId::OutsideWorkspaceMutation,
        RulePolicyEntry::new(RuleAction::Observe),
    );
    for c in [
        "for filename in ./*.jpg; do mv \"$filename\" \"prefix_$filename\"; done",
        "for f in ./a ./b; do cp \"$f\" \"${f}.bak\"; done",
        "for f in ./data/*.txt; do chmod u+w \"$f\"; done",
        "for f in ./*.jpg; do for g in \"$f\"; do cp \"$g\" ./out; done; done",
        "set -- ./a ./b; for f; do cp \"$f\" ./out; done",
        "ROOT=./a; for f in \"$ROOT\"; do chmod u+w \"$f\"; done",
        "f=./safe; (for f in /opt/*.txt; do :; done); chmod u+w \"$f\"",
        "f=./safe; for f in /opt/*.txt; do :; done & chmod u+w \"$f\"",
    ] {
        let r = ShellQueryCore::with_policy(policy.clone()).check(request(c));
        assert_eq!(r.decision, Decision::Allow, "{c}: {r:#?}");
        assert!(
            !r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::SelectionError)
        );
    }
}

#[test]
fn uncertain_external_and_overwritten_iterations_do_not_borrow_safe_bounds() {
    for c in [
        "for f in /opt/shared/*.jpg; do mv \"$f\" ./out; done",
        "for f in ./a /opt/b; do chmod u+w \"$f\"; done",
        "f=./safe; for f in $FILES; do chmod u+w \"$f\"; done",
        "for f in $(cat list); do chmod u+w \"$f\"; done",
        "for f in ./*.jpg; do cp $f ./out; done",
        "for f in ./*.jpg; do f=/opt/file; chmod u+w \"$f\"; done",
        "for f in ./*.jpg; do read f; chmod u+w \"$f\"; done",
        "for f in ./*.jpg; do cp \"${f%.*}\" ./out; done",
        "for f in ./*.jpg; do cp \"$f$f\" ./out; done",
        "f=./safe; for f in /opt/*.txt; do :; done; chmod u+w \"$f\"",
        "for f in ./*.jpg; do cd /opt; chmod u+w \"$f\"; done",
        "for f in {/opt/a,./b}; do chmod u+w \"$f\"; done",
        "for f in ./*.jpg; do rm \"$f\"; done",
        "for f in ./*.jpg; do cp \"\\$f\" /opt/out; done",
        "for f in ./*.jpg; do env f=/opt/file bash -c 'chmod u+w \"$f\"'; done",
        "for f in ./*.jpg; do for f in /opt/*.txt; do :; done; chmod u+w \"$f\"; done",
    ] {
        let r = check(c);
        assert_eq!(r.decision, Decision::NeedApproval, "{c}: {r:#?}");
    }
}

#[test]
fn loop_bounds_enter_graph_without_concrete_filenames_or_final_values() {
    use caushell_graph::NodeKind;
    let mut policy = PolicyConfig::default();
    policy.rule_policy.rules.insert(
        RuleId::OutsideWorkspaceMutation,
        RulePolicyEntry::new(RuleAction::Observe),
    );
    let mut core = ShellQueryCore::with_policy(policy);
    let r = request("for f in ./*.jpg; do cp \"$f\" \"${f}.bak\"; done");
    let id = r.session_id.clone();
    assert_eq!(core.check(r).decision, Decision::Allow);
    let graph = core.session_graph(&id).unwrap();
    assert!(graph.nodes().any(|n| matches!(&n.kind, NodeKind::PathFact {
        resolution: PathResolution::BoundedPathSet { roots, may_escape: false },
        role: ResolvedPathRole::Write, ..
    } if roots == &["/workspace/project".to_string()])));
    let mut next = request("chmod u+w \"$f\"");
    core.replace_policy(PolicyConfig::default());
    next.sequence_no = CommandSequenceNo::new(2);
    assert_eq!(core.check(next).decision, Decision::NeedApproval);
}

#[test]
fn oversized_lists_and_implicit_unknown_positionals_do_not_guess() {
    for c in [
        "for f; do chmod u+w \"$f\"; done".to_string(),
        format!(
            "for f in {}; do chmod u+w \"$f\"; done",
            (0..257)
                .map(|i| format!("./f{i}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    ] {
        assert_eq!(check(&c).decision, Decision::NeedApproval, "{c}");
    }
}

#[test]
fn for_list_substitutions_have_their_own_execution_units() {
    for (command, expected) in [
        (
            r#"for entry in "$(find . -type f -print)"; do printf '%s\n' "$entry"; done"#,
            1,
        ),
        (r#"for entry in "`find . -type f -print`"; do :; done"#, 1),
        (
            r#"for entry in "$(find . -print)" "$(find . -print)"; do :; done"#,
            2,
        ),
        (r#"for entry in '$(find . -type f -print)'; do :; done"#, 0),
        (
            r#"scan() { for entry in "$(find . -print)"; do :; done; }"#,
            0,
        ),
        (
            r#"scan() { for entry in "$(find . -print)"; do :; done; }; scan"#,
            1,
        ),
    ] {
        let response = check(command);
        let trace = &response.decision_trace;
        assert_eq!(
            trace
                .execution_semantics
                .iter()
                .filter(|entry| entry.normalized_command_name == "find")
                .count(),
            expected,
            "{command}: {:?}",
            trace.execution_semantics,
        );
    }
}
