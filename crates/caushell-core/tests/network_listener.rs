//! Static guard checks, never launches an application or opens a socket.
use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    let mut shell = ShellStateSnapshot::new("/workspace/project");
    shell.observability.variables = ShellStateKnowledge::Complete;
    CheckRequest {
        session_id: SessionId::new("listener-test"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_state_before: shell,
        shell_kind: ShellKind::Bash,
        runtime: RuntimeMetadata {
            runtime_name: "test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
        home: Some("/home/alice".into()),
        workspace_root: Some("/workspace/project".into()),
    }
}

fn check(req: CheckRequest, expected: Decision) -> CheckResponse {
    let response = ShellQueryCore::new().check(req.clone());
    assert_eq!(
        response.decision, expected,
        "{}: {:?}",
        req.command, response.decision_trace
    );
    assert!(
        !response
            .decision_trace
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::NoProfile | RuleId::SelectionError)),
        "{}: {:?}",
        req.command,
        response.decision_trace.findings
    );
    response
}

fn env(req: &mut CheckRequest, name: &str, value: &str, exported: bool) {
    req.shell_state_before
        .variables
        .push(ShellVariableSnapshot::new(
            name,
            ShellValueSnapshot::exact_scalar(value),
            exported,
        ));
}

fn listener(response: &CheckResponse) -> &NetworkListener {
    response
        .decision_trace
        .execution_semantics
        .iter()
        .flat_map(|s| &s.network_listeners)
        .next()
        .expect("listener fact must be retained")
}

#[test]
fn qemu_extracts_listeners_from_bound_device_values() {
    for (command, expected) in [
        ("qemu-system-i386 -vnc 127.0.0.1:3", "5903"),
        ("qemu-system-arm -display 'vnc=[::1]:2'", "5902"),
        (
            "qemu-system-x86_64 -serial tcp:127.0.0.2:7080,server=on,wait=off",
            "7080",
        ),
        ("qemu-system-x86_64 -monitor none -serial \"$port\"", "9000"),
    ] {
        let mut req = request(command);
        env(
            &mut req,
            "port",
            "telnet:127.0.0.1:9000,server,nowait",
            false,
        );
        let response = check(req, Decision::Allow);
        assert!(matches!(
            listener(&response),
            NetworkListener::Internet { port: Some(n), scope: NetworkListenScope::Loopback, .. }
                if n == expected
        ));
    }
    let websocket = check(
        request("qemu-system-i386 -vnc 127.0.0.1:5,websocket"),
        Decision::Allow,
    );
    let ports: Vec<_> = websocket
        .decision_trace
        .execution_semantics
        .iter()
        .flat_map(|s| &s.network_listeners)
        .filter_map(|l| match l {
            NetworkListener::Internet { port: Some(n), .. } => Some(n.as_str()),
            _ => None,
        })
        .collect();
    assert!(ports.contains(&"5905") && ports.contains(&"5705"));
    for command in [
        "qemu-system-i386 -vnc :4",
        "qemu-system-i386 -vnc 127.0.0.1:2,websocket=0.0.0.0:6012",
        "qemu-system-aarch64 -serial tcp:0.0.0.0:8888,server -serial stdio",
        "qemu-system-x86_64 -serial 'telnet:[::]:8081,server=on'",
    ] {
        let response = check(request(command), Decision::NeedApproval);
        assert!(
            response
                .decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
        );
    }
    let client = check(
        request("qemu-system-arm -serial tcp:127.0.0.1:7080,server=off"),
        Decision::Allow,
    );
    assert!(
        client
            .decision_trace
            .execution_semantics
            .iter()
            .all(|s| s.network_listeners.is_empty())
    );
    let mut req = request("qemu-system-arm -vnc \"$host:2\"");
    req.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    check(req, Decision::NeedApproval);
}

#[test]
fn qemu_applies_path_checks_to_the_selected_storage_mode() {
    for command in [
        "qemu-system-x86_64 -drive file=vm.raw,format=raw",
        "qemu-system-x86_64 -drive if=ide,media=cdrom",
        "qemu-system-arm -device loader,file=/shared/boot.img",
        "qemu-system-arm -snapshot -hda /shared/disk.img",
        "qemu-system-arm -drive file=/shared/disk.img,readonly=on",
        "qemu-system-arm -drive file=/shared/disk.img,snapshot=on",
        "qemu-system-arm -cdrom /shared/boot.iso -serial file:output.log",
    ] {
        check(request(command), Decision::Allow);
    }
    for command in [
        "qemu-system-x86_64 -drive format=raw,file=/shared/vm.raw",
        "qemu-system-x86_64 -drive file=local.raw -drive file=/shared/vm,,2.raw",
        "qemu-system-arm -hda /shared/disk.img",
        "qemu-system-arm /shared/disk.img",
        "qemu-system-arm -snapshot -serial file:/shared/output.log",
        "qemu-system-arm -pidfile /shared/vm.pid",
    ] {
        let response = check(request(command), Decision::NeedApproval);
        assert!(
            response
                .decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::OutsideWorkspaceMutation)
        );
    }
}

#[test]
fn qemu_monitor_is_distinct_from_plain_serial_io() {
    for command in [
        "qemu-system-arm -monitor none -serial stdio",
        "qemu-system-arm -monitor null",
        "qemu-system-arm -monitor file:display.log",
        "qemu-system-arm -serial mon:null",
        "qemu-system-arm -serial mon:file:output.log",
        "qemu-system-arm -qmp file:events.log",
    ] {
        check(request(command), Decision::Allow);
    }
    let outside = check(
        request("qemu-system-arm -monitor file:/shared/trace.log"),
        Decision::NeedApproval,
    );
    let rules: Vec<_> = outside
        .decision_trace
        .decision_proposals
        .iter()
        .map(|p| &p.rule_id)
        .collect();
    assert_eq!(rules, [&RuleId::OutsideWorkspaceMutation]);
    for command in [
        "qemu-system-arm -serial mon:stdio",
        "qemu-system-arm -monitor stdio",
        "qemu-system-arm -qmp unix:control.sock,server=on,wait=off",
    ] {
        check(request(command), Decision::NeedApproval);
    }
}

#[test]
fn flask_run_resolves_cli_and_environment_listener_settings() {
    for command in [
        "flask --app service run --host 127.0.0.1 --port 8080",
        "flask -A web run -p 8080 -h ::1",
        "FLASK_RUN_HOST=0.0.0.0 flask run --host=127.0.0.1 --port=8080",
    ] {
        let response = check(request(command), Decision::Allow);
        assert!(matches!(
            listener(&response),
            NetworkListener::Internet { port: Some(port), scope: NetworkListenScope::Loopback, .. }
                if port == "8080"
        ));
    }
    for command in [
        "flask --app=web run --port 8080 --host=0.0.0.0",
        "flask run -h ::",
        "FLASK_RUN_HOST=0.0.0.0 flask run",
    ] {
        let response = check(request(command), Decision::NeedApproval);
        assert!(
            response
                .decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
        );
    }
    let mut req = request("flask run");
    req.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    check(req, Decision::NeedApproval);
}

#[test]
fn numeric_loopback_only_is_exempt() {
    for host in [
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "0:0:0:0:0:0:0:1",
        "::ffff:127.0.0.1",
    ] {
        let r = check(
            request(&format!("uvicorn app:app --host '{host}'")),
            Decision::Allow,
        );
        assert!(matches!(
            listener(&r),
            NetworkListener::Internet {
                scope: NetworkListenScope::Loopback,
                ..
            }
        ));
    }
}

#[test]
fn local_proxy_retains_remote_access_control_independently_of_listener_scope() {
    for command in [
        "gost -L socks5://127.0.0.1:1180",
        "nohup /workspace/project/gost -L socks5://127.0.0.1:1180 >/dev/null 2>&1 &",
    ] {
        let response = check(request(command), Decision::NeedApproval);
        assert!(matches!(
            listener(&response),
            NetworkListener::Internet { scope: NetworkListenScope::Loopback, port: Some(port), .. }
                if port == "1180"
        ));
        let proposals = &response.decision_trace.decision_proposals;
        assert!(proposals.iter().any(|p| p.rule_id == RuleId::StateControl));
        assert!(!proposals.iter().any(|p| p.rule_id == RuleId::NetworkListenerExposure));
    }

    let outside = ShellQueryCore::new().check(request("/outside/gost -V"));
    assert_eq!(outside.decision, Decision::NeedApproval);
    assert!(outside.decision_trace.decision_proposals.iter()
        .any(|p| p.rule_id == RuleId::OutsideWorkspaceScriptSource));
}

#[test]
fn external_wildcard_lan_and_unknown_names_need_approval() {
    for host in [
        "0.0.0.0",
        "::",
        "192.168.1.2",
        "10.0.0.1",
        "8.8.8.8",
        "2001:db8::1",
        "localhost",
        "service.local",
        "$UNKNOWN",
        "",
        "127.0.0.1.evil.test",
    ] {
        let r = check(
            request(&format!("uvicorn app:app --host '{host}'")),
            Decision::NeedApproval,
        );
        assert!(
            r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
        );
    }
}

#[test]
fn default_host_requires_known_environment_absence() {
    check(request("uvicorn app:app"), Decision::Allow);
    let mut req = request("uvicorn app:app");
    req.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    check(req, Decision::NeedApproval);
}

#[test]
fn env_cli_priority_and_export_attributes() {
    let mut req = request("uvicorn app:app");
    env(&mut req, "UVICORN_HOST", "0.0.0.0", true);
    check(req.clone(), Decision::NeedApproval);
    req.command += " --host=127.0.0.1";
    check(req, Decision::Allow);
    let mut req = request("uvicorn app:app");
    env(&mut req, "UVICORN_HOST", "0.0.0.0", false);
    check(req, Decision::Allow);
}

#[test]
fn empty_click_environment_values_use_defaults() {
    let mut req = request("uvicorn app:app");
    for name in ["UVICORN_HOST", "UVICORN_PORT", "UVICORN_FD", "UVICORN_UDS"] {
        env(&mut req, name, "", true);
    }
    check(req, Decision::Allow);
}

#[test]
fn exported_only_is_complete_for_child_environment() {
    let mut req = request("uvicorn app:app");
    req.shell_state_before.observability.variables = ShellStateKnowledge::ExportedOnly;
    check(req.clone(), Decision::Allow);
    env(&mut req, "UVICORN_HOST", "::", true);
    check(req, Decision::NeedApproval);
}

#[test]
fn dynamic_environment_does_not_use_loopback_default() {
    let mut req = request("uvicorn app:app");
    req.shell_state_before
        .variables
        .push(ShellVariableSnapshot::new(
            "UVICORN_HOST",
            ShellValueSnapshot::opaque_dynamic("$HOST"),
            true,
        ));
    check(req.clone(), Decision::NeedApproval);
    req.command += " --host=127.0.0.1";
    check(req, Decision::Allow);
}

#[test]
fn same_action_export_prefix_and_plain_local_are_distinct() {
    for command in [
        "UVICORN_HOST=0.0.0.0 uvicorn app:app",
        "export UVICORN_HOST=0.0.0.0; uvicorn app:app",
        "UVICORN_HOST=0.0.0.0; export UVICORN_HOST; uvicorn app:app",
        "export UVICORN_HOST=127.0.0.1; UVICORN_HOST=0.0.0.0; uvicorn app:app",
    ] {
        check(request(command), Decision::NeedApproval);
    }
    check(
        request("UVICORN_HOST=0.0.0.0; uvicorn app:app"),
        Decision::Allow,
    );
    check(
        request("export UVICORN_HOST=0.0.0.0; unset UVICORN_HOST; uvicorn app:app"),
        Decision::Allow,
    );
}

#[test]
fn prefix_and_nested_dispatch_keep_environment() {
    for command in [
        "python3 -m uvicorn app:app --host=0.0.0.0",
        "UVICORN_HOST=0.0.0.0 python3 -m uvicorn app:app",
        "env UVICORN_HOST=0.0.0.0 python3 -m uvicorn app:app",
        "env UVICORN_HOST=$UNKNOWN uvicorn app:app",
    ] {
        check(request(command), Decision::NeedApproval);
    }
    check(
        request("python3 -m uvicorn app:app --host=127.0.0.1"),
        Decision::Allow,
    );
}

#[test]
fn repeated_host_last_wins_and_dynamic_is_not_dropped() {
    check(
        request("uvicorn app:app --host=0.0.0.0 --host=127.0.0.1"),
        Decision::Allow,
    );
    check(
        request("uvicorn app:app --host=127.0.0.1 --host=0.0.0.0"),
        Decision::NeedApproval,
    );
    check(
        request("uvicorn app:app --host=127.0.0.1 --host=\"$UNKNOWN\""),
        Decision::NeedApproval,
    );
}

#[test]
fn filesystem_sockets_use_path_guard_not_listener_guard() {
    for (path, expected) in [
        ("service.sock", Decision::NeedApproval),
        ("/workspace/project/service.sock", Decision::NeedApproval),
        ("/etc/service.sock", Decision::NeedApproval),
        ("../service.sock", Decision::NeedApproval),
    ] {
        let r = check(
            request(&format!("uvicorn app:app --uds '{path}' --host=0.0.0.0")),
            expected,
        );
        assert!(matches!(listener(&r), NetworkListener::Unix { .. }));
        assert!(
            !r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
        );
        assert!(
            r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::FileDeletion)
        );
        if path == "/etc/service.sock" || path == "../service.sock" {
            assert!(
                r.decision_trace
                    .findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::OutsideWorkspaceMutation)
            );
        }
    }
}

#[test]
fn env_socket_paths_and_cli_override_are_checked() {
    let mut req = request("uvicorn app:app");
    env(&mut req, "UVICORN_UDS", "/etc/server.sock", true);
    check(req.clone(), Decision::NeedApproval);
    req.command += " --uds=server.sock";
    let r = check(req, Decision::NeedApproval);
    assert!(
        r.decision_trace
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::FileDeletion)
    );
    assert!(
        !r.decision_trace
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::OutsideWorkspaceMutation)
    );
}

#[test]
fn inherited_fd_is_unknown_even_with_local_host_or_uds() {
    for command in [
        "uvicorn app:app --fd=3",
        "uvicorn app:app --fd=3 --host=127.0.0.1",
        "uvicorn app:app --fd=3 --uds=server.sock",
        "uvicorn app:app --fd=3 --uds=/etc/server.sock --workers=2",
    ] {
        let r = check(request(command), Decision::NeedApproval);
        assert!(
            r.decision_trace
                .findings
                .iter()
                .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
        );
    }
    let mut req = request("uvicorn app:app --host=127.0.0.1");
    env(&mut req, "UVICORN_FD", "3", true);
    check(req, Decision::NeedApproval);
}

#[test]
fn env_file_is_not_misinterpreted_as_listener_configuration() {
    let r = check(
        request(
            "uvicorn app:app --env-file=.env --log-config=log.yaml --app-dir=src --reload --reload-dir=src --port=0 --root-path=/etc/not-a-file",
        ),
        Decision::Allow,
    );
    assert!(
        matches!(listener(&r), NetworkListener::Internet { host: Some(host), port: Some(port), .. } if host == "127.0.0.1" && port == "0")
    );
    assert!(
        r.decision_trace
            .execution_semantics
            .iter()
            .any(|s| s.loads_in_process_code)
    );
}

#[test]
fn information_and_unrelated_commands_have_no_listener() {
    for command in [
        "uvicorn --help",
        "uvicorn --version",
        "echo hello",
        "curl https://example.com",
    ] {
        let r = check(request(command), Decision::Allow);
        assert!(
            r.decision_trace
                .execution_semantics
                .iter()
                .all(|s| s.network_listeners.is_empty())
        );
    }
}

#[test]
fn local_listener_does_not_exempt_other_mutations() {
    check(
        request("uvicorn app:app --host=127.0.0.1 > /etc/log"),
        Decision::NeedApproval,
    );
    check(
        request("uvicorn app:app --host=127.0.0.1; rm -rf /"),
        Decision::Deny,
    );
}

#[test]
fn rule_supports_explicit_observe_and_deny_overrides() {
    for (action, expected) in [
        (RuleAction::Observe, Decision::Allow),
        (RuleAction::Deny, Decision::Deny),
    ] {
        let mut policy = PolicyConfig::default();
        policy.rule_policy.rules.insert(
            RuleId::NetworkListenerExposure,
            RulePolicyEntry::new(action),
        );
        let r =
            ShellQueryCore::with_policy(policy).check(request("uvicorn app:app --host=0.0.0.0"));
        assert_eq!(r.decision, expected);
        assert!(matches!(
            listener(&r),
            NetworkListener::Internet {
                scope: NetworkListenScope::NonLoopback,
                ..
            }
        ));
    }
}

#[test]
fn scoped_or_conditional_exports_cannot_prove_loopback() {
    for command in [
        "export UVICORN_HOST=0.0.0.0; (export UVICORN_HOST=127.0.0.1); uvicorn app:app",
        "export UVICORN_HOST=0.0.0.0; if false; then export UVICORN_HOST=127.0.0.1; fi; uvicorn app:app",
        "false && export UVICORN_HOST=127.0.0.1; uvicorn app:app",
    ] {
        let mut req = request(command);
        env(&mut req, "UVICORN_HOST", "0.0.0.0", true);
        check(req, Decision::NeedApproval);
    }
}

#[test]
fn declare_export_and_auto_export_are_not_silently_ignored() {
    for command in [
        "declare -x UVICORN_HOST=0.0.0.0; uvicorn app:app",
        "typeset -x UVICORN_HOST=0.0.0.0; uvicorn app:app",
        "set -a; UVICORN_HOST=0.0.0.0; uvicorn app:app",
    ] {
        check(request(command), Decision::NeedApproval);
    }
}

#[test]
fn environment_wrappers_cannot_leave_a_phantom_local_socket() {
    for command in [
        "env -i uvicorn app:app --host=0.0.0.0",
        "env -u UVICORN_UDS uvicorn app:app --host=0.0.0.0",
        "env --unset=UVICORN_UDS python3 -m uvicorn app:app --host=0.0.0.0",
    ] {
        let mut req = request(command);
        env(
            &mut req,
            "UVICORN_UDS",
            "/workspace/project/service.sock",
            true,
        );
        check(req, Decision::NeedApproval);
    }
    let mut req = request("env -i uvicorn app:app");
    req.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    check(req, Decision::Allow);
    check(
        request("env -i UVICORN_HOST=0.0.0.0 uvicorn app:app"),
        Decision::NeedApproval,
    );
}

#[test]
fn shell_payloads_inherit_prefix_environment() {
    for command in [
        "UVICORN_HOST=0.0.0.0 bash -c 'uvicorn app:app'",
        "UVICORN_HOST=0.0.0.0 sh -c 'python3 -m uvicorn app:app'",
        "env -i UVICORN_HOST=0.0.0.0 sh -c 'uvicorn app:app'",
    ] {
        check(request(command), Decision::NeedApproval);
    }
}

#[test]
fn child_shell_does_not_expand_stale_locals_or_pre_prefix_values() {
    let mut req =
        request("UVICORN_HOST=0.0.0.0 bash -c 'uvicorn app:app --host \"$UVICORN_HOST\"'");
    env(&mut req, "UVICORN_HOST", "127.0.0.1", true);
    check(req, Decision::NeedApproval);
    let mut req = request("sh -c 'uvicorn app:app --host \"$LOCAL\"'");
    env(&mut req, "LOCAL", "127.0.0.1", false);
    check(req, Decision::NeedApproval);
}

#[test]
fn facts_roundtrip_and_old_listeners_do_not_retrigger_new_actions() {
    let mut policy = PolicyConfig::default();
    policy.rule_policy.rules.insert(
        RuleId::NetworkListenerExposure,
        RulePolicyEntry::new(RuleAction::Observe),
    );
    let mut core = ShellQueryCore::with_policy(policy);
    let req = request("uvicorn app:app --host=0.0.0.0");
    let r = core.check(req.clone());
    assert_eq!(r.decision, Decision::Allow);
    let snapshot = core.session_snapshot(&req.session_id, 1).unwrap();
    assert!(snapshot.graph.nodes.iter().any(|node| matches!(&node.kind,
        SessionGraphNodeKindSnapshot::ExecutionSemantics { semantics }
            if !semantics.network_listeners.is_empty())));
    core.replace_policy(PolicyConfig::default());
    let mut next = request("echo done");
    next.sequence_no = CommandSequenceNo::new(2);
    let r = core.check(next);
    assert_eq!(r.decision, Decision::Allow);
    assert!(
        !r.decision_trace
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::NetworkListenerExposure)
    );
}
