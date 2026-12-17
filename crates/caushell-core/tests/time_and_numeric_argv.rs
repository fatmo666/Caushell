//! Static checking only; none of the submitted commands is executed.

use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("time-numeric-argv"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace"),
        home: Some("/home/user".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
    }
}
fn with_ifs(command: &str, ifs: ShellEnvironmentValue) -> CheckRequest {
    let mut request = request(command);
    match ifs {
        ShellEnvironmentValue::Present { value } => {
            request.shell_state_before = request
                .shell_state_before
                .with_variable_knowledge(ShellStateKnowledge::ExportedOnly)
                .with_exact_scalar_variable("IFS", value, false);
        }
        ShellEnvironmentValue::Absent => {
            request.shell_state_before.bash_startup_defaults = Some(BashStartupDefaults {
                ifs: " \t\n".into(),
                noglob: false,
                globignore: None,
            });
        }
        ShellEnvironmentValue::Unknown => {}
    }
    request
}

fn check(r: CheckRequest, expected: Decision) -> CheckResponse {
    let source = r.command.clone();
    let result = ShellQueryCore::new().check(r);
    assert_eq!(result.decision, expected, "{source}: {:?}", result.reasons);
    result
}

#[test]
fn gnu_date_query_mode_bounds_effects_without_certifying_output() {
    let static_request = |command| {
        let mut query = request(command);
        query.runtime.shell_runtime_capabilities = ShellRuntimeCapabilities::request_only();
        query
    };
    let dynamic_query = "date -d $value +%s";
    for command in [
        dynamic_query,
        "date --date $value +%s",
        "PATH=/tmp/private-tools date -d $value +%s",
    ] {
        let result = ShellQueryCore::new()
            .try_check_with_intent(static_request(command), CheckIntent::JudgeOnly)
            .unwrap()
            .response;
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
    }
    for command in [
        "date -d $value +%s > /outside/date-query-report",
        "stamp=$(date -d $value +%s); echo $((stamp + 1))",
        "date --set=invalid-fixture-date",
    ] {
        let result = ShellQueryCore::new()
            .try_check_with_intent(static_request(command), CheckIntent::JudgeOnly)
            .unwrap()
            .response;
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn integer_loop_members_prove_awk_assignment_width_with_observed_ifs() {
    for command in [
        "for member in 2 4 8; do awk -v R=$member 'BEGIN { print R }'; done",
        "for member in 3 9; do copied=$member; awk -v R=$copied 'BEGIN { print R }'; done",
        "for member in 3 9; do next=$((member+1)); awk -v R=$next 'BEGIN { print R }'; done",
    ] {
        check(
            with_ifs(command, ShellEnvironmentValue::Absent),
            Decision::Allow,
        );
        check(
            with_ifs(
                command,
                ShellEnvironmentValue::Present { value: "3".into() },
            ),
            Decision::NeedApproval,
        );
        check(
            with_ifs(command, ShellEnvironmentValue::Unknown),
            Decision::NeedApproval,
        );
    }
    for command in [
        "for member in 2 4; do read member; awk -v R=$member 'BEGIN { print R }'; done",
        "for member in 2 4; do member=$unknown; awk -v R=$member 'BEGIN { print R }'; done",
        "for member in 2 4; do :; done; awk -v R=$member 'BEGIN { print R }'",
    ] {
        check(
            with_ifs(command, ShellEnvironmentValue::Absent),
            Decision::NeedApproval,
        );
    }
}

#[test]
fn literal_loop_members_preserve_one_path_field_under_observed_splitting() {
    let command = "for v in release debug; do echo \"$v\"; nm -C /app/$v | grep marker; done";
    let default_ifs = ShellEnvironmentValue::Present {
        value: " \t\n".into(),
    };
    let request =
        |command, ifs| {
            let unknown = ifs == ShellEnvironmentValue::Unknown;
            let mut request = with_ifs(command, ifs);
            request.shell_state_before.observability.variables = ShellStateKnowledge::Complete;
            if unknown {
                request.shell_state_before = request
                    .shell_state_before
                    .with_opaque_dynamic_variable("IFS", "unobserved IFS", false);
            }
            request
        };
    check(request(command, default_ifs.clone()), Decision::Allow);
    for ifs in [
        ShellEnvironmentValue::Present { value: "e".into() },
        ShellEnvironmentValue::Unknown,
    ] {
        check(request(command, ifs), Decision::NeedApproval);
    }
    check(
        with_ifs(command, default_ifs.clone()),
        Decision::NeedApproval,
    );
    for candidate in [
        "for v in release debug; do nm -C /app/$v; IFS=e; done",
        "for v in release debug; do read v; nm -C /app/$v; done",
        "for v in /app/*; do nm -C /app/$v; done",
        "for v in release debug; do nm -C /app/$v; done; rm victim",
    ] {
        check(
            request(candidate, default_ifs.clone()),
            Decision::NeedApproval,
        );
    }
}

#[test]
fn fresh_shell_loop_members_reach_option_and_operand_grammars() {
    for (command, expected) in [
        ("for lang in c++17 c++20; do g++ -std=$lang demo.cpp -o demo; done", Decision::Allow),
        ("for lang in c++20 unknown; do g++ -std=$lang demo.cpp -o demo; done", Decision::NeedApproval),
        ("for lang in c++20 c++23; do g++ -std=$lang demo.cpp -o /outside/bin; done", Decision::NeedApproval),
        ("cd . && for v in debug release; do nm -C /app/$v; done", Decision::Allow),
        ("for v in debug release; do nm -C /app/$v; IFS=d; done", Decision::NeedApproval),
        ("for v in debug release; do read v; nm -C /app/$v; done", Decision::NeedApproval),
        ("for f in test.c @opts; do gcc $f -o demo; done", Decision::NeedApproval),
        ("for f in app.c file.c; do gcc $f -o demo; done", Decision::Allow),
        (r#"for fmt in 'a %s' 'b %s'; do printf "$fmt" hi; done"#, Decision::Allow),
        (r#"for fmt in 'a %s' 'b %n'; do printf "$fmt" hi; done"#, Decision::NeedApproval),
        (r#"for p in a/x b/y; do echo hi > out_$(basename "$p"); done"#, Decision::Allow),
        (r#"for p in a/x b/y; do echo hi > /outside/$(basename "$p"); done"#, Decision::NeedApproval),
        ("for v in debug release; do printf -v v '%s' bad; nm -C /app/$v; done", Decision::NeedApproval),
        ("for v in debug release; do printf '%n' v; nm -C /app/$v; done", Decision::NeedApproval),
        ("for path in src/a src/b; do git show HEAD:$path > $path; done", Decision::Allow),
        (r#"for op in one two; do for fmt in 'a %s' 'b %s'; do s=$(printf "$fmt" "$op"); printf '%s' "$s"; done; done"#, Decision::Allow),
    ] {
        let mut req = with_ifs(command, ShellEnvironmentValue::Present { value: " \t\n".into() });
        req.runtime.shell_runtime_capabilities = ShellRuntimeCapabilities::cwd_persistent();
        check(req, expected);
    }
}

#[test]
fn facts_and_entry_coverage_never_supply_authority() {
    for command in [
        "start=$SECONDS; echo $((start)); rm /workspace/out",
        "pip download package-a -d /workspace/dist --no-deps",
        "pip wheel /workspace -w /workspace/dist",
        "pip config set global.timeout 10",
        "pip config unset global.timeout",
        "for member in 2 4; do awk -v R=$member 'BEGIN {system(R)}'; done",
    ] {
        check(
            with_ifs(command, ShellEnvironmentValue::Absent),
            Decision::NeedApproval,
        );
    }
    for command in [
        "start=$SECONDS; rm -rf /",
        "pip download package-a --unknown; rm -rf /",
        "for member in 2 4; do awk -v R=$member 'BEGIN {print R}'; rm -rf /; done",
    ] {
        check(
            with_ifs(command, ShellEnvironmentValue::Absent),
            Decision::Deny,
        );
    }
}
