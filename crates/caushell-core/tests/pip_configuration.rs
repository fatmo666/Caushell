//! Static checks of Pip configuration and its write effects.
use caushell_core::ShellQueryCore;
use caushell_runner::{FileContentRead, FilesystemView};
use caushell_types::*;
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone)]
struct Files {
    bytes: BTreeMap<String, Vec<u8>>,
    links: BTreeMap<String, String>,
    unavailable: bool,
    tampered: bool,
    wrong_source: bool,
}
impl Files {
    fn clean() -> Self {
        Self {
            bytes: Default::default(),
            links: Default::default(),
            unavailable: false,
            tampered: false,
            wrong_source: false,
        }
    }
    fn file(mut self, path: &str, text: &str) -> Self {
        self.bytes.insert(path.into(), text.as_bytes().to_vec());
        self
    }
}
impl FilesystemView for Files {
    fn entry(&self, path: &str) -> FilesystemEntry {
        if self.unavailable {
            return FilesystemEntry::Unavailable {
                reason: "fixture unavailable".into(),
            };
        }
        if let Some(target) = self.links.get(path) {
            return FilesystemEntry::Symlink {
                target: target.clone(),
            };
        }
        if self.bytes.contains_key(path) {
            return FilesystemEntry::File;
        }
        if matches!(
            path,
            "/" | "/workspace" | "/etc" | "/opt" | "/outside" | "/home" | "/home/test"
        ) || self
            .bytes
            .keys()
            .chain(self.links.keys())
            .any(|p| p.starts_with(&format!("{}/", path.trim_end_matches('/'))))
        {
            FilesystemEntry::Directory
        } else {
            FilesystemEntry::Missing
        }
    }
    fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
        if self.unavailable {
            return FileContentRead::failed(
                FileContentSource::Unavailable,
                path,
                limit,
                FileContentStatus::Unavailable,
                "fixture",
            );
        }
        if let Some(bytes) = self.bytes.get(path) {
            let mut r = FileContentRead::complete(
                FileContentSource::SuppliedView,
                path,
                limit,
                Some(FileContentIdentity {
                    device: 1,
                    inode: 1,
                    size: bytes.len() as u64,
                    modified_seconds: 1,
                    modified_nanos: 0,
                    changed_seconds: 1,
                    changed_nanos: 0,
                }),
                bytes.clone(),
            );
            if self.tampered {
                r.observation.sha256 = Some("bad hash".into());
            }
            if self.wrong_source {
                r.observation.source = FileContentSource::Unavailable;
            }
            r
        } else {
            FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                FileContentStatus::Missing,
                "observed absent",
            )
        }
    }
}
fn request(command: &str, extra: &[(&str, &str)]) -> CheckRequest {
    let mut req = CheckRequest {
        session_id: SessionId::new("pip-configuration"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace")
            .with_variable_knowledge(ShellStateKnowledge::Complete),
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "configuration-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    };
    req.shell_state_before.variables = extra
        .iter()
        .map(|(name, value)| ShellVariableSnapshot {
            name: (*name).into(),
            value: ShellValueSnapshot::exact_scalar(*value),
            exported: true,
        })
        .collect();
    req
}
fn check(command: &str, files: Files, env: &[(&str, &str)]) -> CheckResponse {
    ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files))
        .check(request(command, env))
}
fn parse(r: &CheckResponse) -> &ToolConfigParseEvidence {
    r.decision_trace
        .evidence
        .iter()
        .find_map(|e| {
            if let EvidenceKind::ToolConfigParse(p) = &e.kind {
                Some(p)
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("{:?}", r.reasons))
}
fn expect(command: &str, files: Files, env: &[(&str, &str)], decision: Decision) -> CheckResponse {
    let r = check(command, files, env);
    assert_eq!(
        r.decision,
        decision,
        "{command}: {:?}\n{:#?}",
        r.reasons,
        parse(&r)
    );
    r
}
#[test]
fn readonly_queries_with_config_loading_disabled() {
    for cmd in [
        "pip --disable-pip-version-check list",
        "pip list --disable-pip-version-check",
        "pip show package",
        "pip check",
        "pip config list",
        "pip config debug",
        "pip config get global.timeout",
    ] {
        let r = expect(
            cmd,
            Files::clean(),
            &[("PIP_CONFIG_FILE", "/dev/null")],
            Decision::Allow,
        );
        assert!(parse(&r).complete, "{cmd}");
    }
    expect("pip list", Files::clean(), &[], Decision::NeedApproval);
}

#[cfg(unix)]
#[test]
fn ordinary_requests_keep_known_writes_and_unknown_configuration_separate() {
    let workspace = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("pip-request-{}", std::process::id()));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("pip.conf"), "[show]\nlog = ./from-config.log\n").unwrap();
    std::fs::write(workspace.join("outside.conf"), "[show]\nlog = /opt/pip.log\n").unwrap();
    let cwd = workspace.to_str().unwrap();
    let check = |command| {
        let mut req = request(command, &[]);
        req.shell_state_before = ShellStateSnapshot::new(cwd);
        req.workspace_root = Some(cwd.to_owned());
        ShellQueryCore::new().check(req)
    };
    for (command, expected) in [
        ("pip show", Decision::Allow),
        ("pip show package", Decision::Allow),
        ("pip3 show package", Decision::Allow),
        ("pip list", Decision::NeedApproval),
        ("pip show package --unknown-option", Decision::NeedApproval),
        ("pip show package > /opt/pip.log", Decision::NeedApproval),
        ("pip show --log /opt/pip.log package", Decision::NeedApproval),
        ("PIP_LOG=/opt/pip.log pip show package", Decision::NeedApproval),
        ("PIP_LOG=\"$UNOBSERVED\" pip show package", Decision::NeedApproval),
        (
            "PIP_CONFIG_FILE=./outside.conf pip show package",
            Decision::NeedApproval,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null pip --isolated show package",
            Decision::Allow,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null pip --isolated show --log ./pip.log package",
            Decision::Allow,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null pip --isolated show --log /opt/pip.log package",
            Decision::NeedApproval,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null pip --isolated install --target ./deps package",
            Decision::Allow,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null pip --isolated install --target /opt/deps package",
            Decision::NeedApproval,
        ),
        (
            "PIP_CONFIG_FILE=/dev/null PYTHONPYCACHEPREFIX=/opt/pycache pip --isolated show package",
            Decision::NeedApproval,
        ),
    ] {
        let r = check(command);
        assert_eq!(
            r.decision,
            expected,
            "{command}: {:?}\n{:#?}",
            r.reasons,
            parse(&r)
        );
    }
    let r = check("PIP_CONFIG_FILE=./pip.conf pip --isolated show package");
    assert_eq!(r.decision, Decision::Allow);
    assert!(!parse(&r).complete);
    let log = workspace.join("from-config.log");
    assert!(r.decision_trace.path_targets.iter().any(|path| {
        path.operation == PathTargetOperation::Write
            && path.lexical.concrete_path() == log.to_str()
    }));
    std::fs::remove_dir_all(workspace).unwrap();
}

#[test]
fn configuration_environment_and_cli_precedence_preserve_real_writes() {
    let files = Files::clean().file(
        "/workspace/pip.conf",
        "[global]\nlog = /workspace/global\n[show]\nlog = /outside/final\n",
    );
    let config = [("PIP_CONFIG_FILE", "/workspace/pip.conf")];
    expect(
        "pip show package",
        files.clone(),
        &config,
        Decision::NeedApproval,
    );
    expect(
        "pip --log /workspace/cli show package",
        files.clone(),
        &config,
        Decision::Allow,
    );
    expect(
        "pip show --log=/workspace/cli package",
        files.clone(),
        &config,
        Decision::Allow,
    );
    expect(
        "pip show package",
        files,
        &[config[0], ("PIP_LOG", "/workspace/env")],
        Decision::Allow,
    );
}
#[test]
fn isolated_and_explicit_config_do_not_mean_no_configuration() {
    let files = Files::clean().file("/workspace/pip.conf", "[global]\nlog=/outside/log\n");
    expect(
        "pip --isolated show package",
        files.clone(),
        &[("PIP_CONFIG_FILE", "/workspace/pip.conf")],
        Decision::NeedApproval,
    );
    expect(
        "pip show package",
        files,
        &[("PIP_CONFIG_FILE", "/dev/null")],
        Decision::Allow,
    );
    expect(
        "pip --isolated show package",
        Files::clean(),
        &[("PIP_LOG", "/outside/ignored")],
        Decision::Allow,
    );
}
#[test]
fn install_targets_and_logs_are_checked_independently() {
    let files = Files::clean();
    let env = [("PIP_TARGET", "./site"), ("PIP_LOG", "./local.log")];
    let r = expect("pip install -e .", files.clone(), &env, Decision::Allow);
    for target in ["/workspace/site", "/workspace/local.log"] {
        assert!(r.decision_trace.path_targets.iter().any(|fact| {
            fact.operation == PathTargetOperation::Write
                && fact.lexical.concrete_path() == Some(target)
        }));
    }
    assert!(parse(&r).errors.is_empty());
    for cmd in [
        "pip install --target /outside/site .",
        "pip install -e . --log /outside/build.log",
        "pip install . --report /outside/report.json",
        "pip install . > /outside/report",
        "pip --isolated install .",
    ] {
        expect(cmd, files.clone(), &env, Decision::NeedApproval);
    }
    for (key, value) in [
        ("PIP_TARGET", "/outside/site"),
        ("PIP_LOG", "/outside/build.log"),
        ("PIP_CACHE_DIR", "/outside/cache"),
        ("XDG_CACHE_HOME", "/outside/cache"),
        ("HOME", "/outside/home"),
    ] {
        let mut vars = env.to_vec();
        vars.retain(|(name, _)| *name != key);
        vars.push((key, value));
        let r = expect("pip install .", files.clone(), &vars, Decision::NeedApproval);
        assert!(parse(&r).errors.is_empty(), "{key}");
    }
    expect("pip install .", files.clone(), &[], Decision::NeedApproval);
    expect("pip install .", files, &[("PIP_TARGET", "")], Decision::NeedApproval);
}

#[test]
fn install_respects_target_log_and_cache_precedence() {
    let path = "/workspace/pip.conf";
    let files = Files::clean().file(
        path,
        "[install]\ntarget=/outside/site\nlog=/outside/log\ncache-dir=/outside/cache\n",
    );
    let config = [("PIP_CONFIG_FILE", path)];
    let inside = [
        config[0],
        ("PIP_TARGET", "./lib"),
        ("PIP_LOG", "./build.log"),
        ("PIP_CACHE_DIR", "./cache"),
    ];
    expect("pip install .", files.clone(), &inside, Decision::Allow);
    for i in 1..inside.len() {
        let mut vars = inside.to_vec();
        vars.remove(i);
        expect("pip install .", files.clone(), &vars, Decision::NeedApproval);
    }
    expect(
        "pip3 install -t lib --cache-dir cache --log build.log .",
        files,
        &[config[0], ("PIP_TARGET", "/outside/site"), ("PIP_LOG", "/outside/log")],
        Decision::Allow,
    );
    for (cmd, expected) in [
        ("pip install -t lib . --cache-dir /outside/cache", Decision::NeedApproval),
        ("pip --cache-dir /outside/cache install -t lib . --no-cache-dir", Decision::Allow),
        ("pip --no-cache-dir install -t lib . --cache-dir /outside/cache", Decision::NeedApproval),
    ] {
        expect(cmd, Files::clean(), &[], expected);
    }
}

#[test]
fn config_modification_with_an_unresolved_destination_stays_ask() {
    let files = Files::clean().file("/workspace/settings.ini", "[global]\ntimeout=5\n");
    for command in [
        "pip config set global.timeout 10",
        "pip config --site unset global.timeout",
        "pip config --user set global.timeout 10",
        "pip config --global set global.timeout 10",
    ] {
        expect(
            command,
            files.clone(),
            &[("PIP_CONFIG_FILE", "/workspace/settings.ini")],
            Decision::NeedApproval,
        );
    }
}
#[test]
fn unavailable_runtime_content_and_unmodeled_data_stay_ask() {
    let path = "/workspace/pip.conf";
    let config = [("PIP_CONFIG_FILE", path)];
    for fault in 0..3 {
        let mut files = Files::clean().file(path, "[global]\nlog=/workspace/log\n");
        match fault {
            0 => files.unavailable = true,
            1 => files.tampered = true,
            _ => files.wrong_source = true,
        }
        expect("pip show package", files, &config, Decision::NeedApproval);
    }
    for data in [
        "[global]\nunknown-control=true\n",
        "[global]\nlog=x\n malformed",
        "[DEFAULT]\nlog=x\n[show]\nquiet=true",
        "[global]\nlog=/workspace/log\nlog=/outside/log",
    ] {
        let r = expect(
            "pip show package",
            Files::clean().file(path, data),
            &config,
            Decision::NeedApproval,
        );
        assert!(!parse(&r).complete);
    }
    for env in [
        [("PYTHONPATH", "/workspace/code")],
        [("PIP_PYTHON", "/other/python")],
        [("PIP_log", "/outside/log")],
        [("PIP_AUTO_COMPLETE", "1")],
        [("PYTHONWARNINGS", "ignore::payload.Warning")],
    ] {
        expect(
            "pip show package",
            Files::clean(),
            &env,
            Decision::NeedApproval,
        );
    }
}
#[test]
fn namespace_changes_execution_and_deny_are_independent() {
    expect("pip install package --target /workspace/site", Files::clean(), &[], Decision::Allow);
    for cmd in [
        "pip show package > /etc/pip.conf",
        "touch /etc/pip.conf; PIP_CONFIG_FILE=/etc/pip.conf pip show package",
        "python -c 'print(1)'",
        "pip download package -d /workspace/dist --no-deps",
        "pip install package --target /outside/site",
    ] {
        let r = check(cmd, Files::clean(), &[]);
        assert_eq!(r.decision, Decision::NeedApproval, "{cmd}: {:?}", r.reasons);
    }
    for cmd in [
        "pip show package; rm -rf /",
        "pip --unknown show package; rm -rf /",
        "LD_PRELOAD=/outside/lib.so pip show package; rm -rf /",
    ] {
        assert_eq!(
            check(cmd, Files::clean(), &[]).decision,
            Decision::Deny,
            "{cmd}"
        );
    }
}

#[test]
fn native_bootstrap_operands_repetition_and_data_keep_their_ownership() {
    // Native bootstrap sees this literal even past the option terminator. It
    // must not expose a global log that our non-isolated env merge had hidden.
    expect(
        "pip show -- --isolated",
        Files::clean().file("/workspace/pip.conf", "[global]\nlog=/outside/global\n"),
        &[
            ("PIP_CONFIG_FILE", "/workspace/pip.conf"),
            ("PIP_LOG", "/workspace/env"),
        ],
        Decision::NeedApproval,
    );
    for cmd in [
        "pip --log show --isolated show package",
        "pip --log --isolated show package",
        "PIP_log=/outside/log pip show package",
        "pip freeze",
        "pip config --editor 'touch /workspace/marker' edit",
        "pip config --site --editor true edit",
    ] {
        assert_eq!(
            check(cmd, Files::clean(), &[]).decision,
            Decision::NeedApproval,
            "{cmd}"
        );
    }
    expect(
        "pip --log /outside/old show --log /workspace/final package",
        Files::clean(),
        &[],
        Decision::Allow,
    );
    expect(
        "pip show --log /workspace/old --log /outside/final package",
        Files::clean(),
        &[],
        Decision::NeedApproval,
    );
    let f = Files::clean().file(
        "/workspace/pip.conf",
        "[global]\nlog = /workspace/$(touch marker)\n",
    );
    let r = expect(
        "pip show package",
        f,
        &[("PIP_CONFIG_FILE", "/workspace/pip.conf")],
        Decision::Allow,
    );
    assert!(
        r.decision_trace
            .path_targets
            .iter()
            .any(|p| p.lexical.concrete_path() == Some("/workspace/$(touch marker)"))
    );
    let mut policy = PolicyConfig::default();
    policy.rule_policy.rules.insert(
        RuleId::ImportedPackageExecution,
        RulePolicyEntry {
            action: RuleAction::Deny,
            trust_sets: Vec::new(),
        },
    );
    let r = ShellQueryCore::with_policy(policy)
        .with_filesystem_view(Arc::new(Files::clean()))
        .check(request("pip install package --target /workspace/site", &[]));
    assert_eq!(r.decision, Decision::Deny);
}
