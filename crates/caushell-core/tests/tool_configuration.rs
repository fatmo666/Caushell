use std::collections::BTreeMap;
use std::sync::Arc;

use caushell_core::ShellQueryCore;
use caushell_runner::{FileContentRead, FilesystemView};
use caushell_types::*;

#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    links: BTreeMap<String, String>,
    unavailable: bool,
    tampered: bool,
    forbid_file_reads: bool,
}

impl Files {
    fn file(mut self, path: &str, content: &str) -> Self {
        self.files.insert(path.into(), content.as_bytes().to_vec());
        self
    }
}

impl FilesystemView for Files {
    fn execution_filesystem_identity(&self) -> Option<ExecutionFilesystemIdentity> {
        ExecutionFilesystemIdentity::current_process()
    }

    fn is_regular_file(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn entry(&self, path: &str) -> FilesystemEntry {
        if let Some(target) = self.links.get(path) {
            FilesystemEntry::Symlink {
                target: target.clone(),
            }
        } else if self.files.contains_key(path) {
            FilesystemEntry::File
        } else if ["/", "/workspace", "/home", "/home/test", "/certs"].contains(&path)
            || self
                .files
                .keys()
                .any(|p| p.starts_with(&format!("{}/", path.trim_end_matches('/'))))
        {
            FilesystemEntry::Directory
        } else {
            FilesystemEntry::Missing
        }
    }

    fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
        assert!(!self.forbid_file_reads, "unexpected content read: {path}");
        if self.unavailable {
            return FileContentRead::failed(
                FileContentSource::Unavailable,
                path,
                limit,
                FileContentStatus::Unavailable,
                "not supplied",
            );
        }
        if let Some(bytes) = self.files.get(path) {
            let mut result = FileContentRead::complete(
                FileContentSource::SuppliedView,
                path,
                limit,
                None,
                bytes.clone(),
            );
            if self.tampered {
                result.observation.sha256 = Some("invalid".into());
            }
            result
        } else {
            FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                FileContentStatus::Missing,
                "absent",
            )
        }
    }
}

fn check(command: &str, files: Files) -> CheckResponse {
    ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files))
        .check(request(command))
}

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("tool-configuration"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace")
            .with_variable_knowledge(ShellStateKnowledge::Complete),
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "test".into(),
            tool_name: None,
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}

fn parse(response: &CheckResponse) -> &ToolConfigParseEvidence {
    response
        .decision_trace
        .evidence
        .iter()
        .find_map(|e| match &e.kind {
            EvidenceKind::ToolConfigParse(e) => Some(e),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{response:#?}"))
}

fn tls_control(response: &CheckResponse) -> bool {
    response.decision_trace.execution_semantics.iter().any(|s| {
        s.state_operations.iter().any(|op| {
            op.domain == StateOperationDomain::ConnectionVerification
                && op.operation == StateOperationKind::Control
        })
    })
}

#[test]
fn explicit_configuration_still_uses_parsed_effects() {
    for (content, decision, tls) in [
        ("cacert /certs/ca.pem\n", Decision::Allow, false),
        ("insecure\n", Decision::NeedApproval, true),
    ] {
        let explicit = check(
            "curl -q -K settings.rc https://example.test",
            Files::default().file("/workspace/settings.rc", content),
        );
        assert_eq!(explicit.decision, decision, "{explicit:#?}");
        assert_eq!(tls_control(&explicit), tls, "{explicit:#?}");
        assert!(parse(&explicit).complete, "{explicit:#?}");
        assert!(
            explicit
                .decision_trace
                .execution_semantics
                .iter()
                .any(|s| s.loads_tool_config && !s.operation_semantics_unresolved)
        );
    }
}

#[test]
fn literal_loop_preserves_native_arguments_through_redirects() {
    let files = || Files::default().file("/workspace/logs/keep", "");
    for command in [
        r#"for version in A B; do git show "$version:README.md" 2>/dev/null | head; done"#,
        r#"for version in A B; do echo "=== $version"; git show $version:README.md 2>/dev/null | head; done"#,
        r#"for tag in v1.0.0 v1.1.0; do echo "=== $tag"; git show $tag:modules/example/source.rb 2>/dev/null | sed -n '55,125p'; done"#,
    ] {
        let response = check(command, files());
        assert_eq!(response.decision, Decision::Allow, "{command}: {:?}", response.reasons);
    }
    let command = r#"for item in /workspace/logs/first /outside/second; do printf '%s' ok > "$item"; done"#;
    let response = check(command, files());
    assert_eq!(response.decision, Decision::NeedApproval, "{:?}", response.reasons);
}

#[test]
fn env_keeps_inline_signal_values_separate_from_the_command() {
    for flag in ["--ignore-signal", "--block-signal", "--default-signal"] {
        let source = format!("for signal in 31 32 64; do env {flag}=$signal true; done");
        let response = check(&source, Files::default());
        assert_eq!(response.decision, Decision::Allow, "{source}: {:?}", response.reasons);
    }
    let response = check("env --ignore-signal INT", Files::default());
    assert_eq!(response.decision, Decision::NeedApproval);
    assert!(response.reasons.iter().any(|reason| reason.contains("command INT")));
}

#[test]
fn env_optional_assignment_preserves_the_wrapped_command() {
    let safe = r#"for setting in "" TERM=x TERM=y; do env $setting true; done"#;
    let response = check(safe, Files::default());
    assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    for source in [
        r#"for setting in "" TERM=x; do env $setting touch /opt/report; done"#,
        r#"for setting in "" "TERM=x rm"; do env $setting true; done"#,
        r#"for setting in "" TERM=x; do env $setting /opt/local-tool; done"#,
    ] {
        let response = check(source, Files::default());
        assert_eq!(response.decision, Decision::NeedApproval, "{source}: {:?}", response.reasons);
    }
}

#[test]
fn composer_package_queries_keep_normal_output_path_checks() {
    let files = || Files::default().file("/workspace/composer.json", "{}");
    for command in [
        "composer show vendor/package --all | head",
        "composer info vendor/package 1.0 --format json",
        "composer validate --no-check-publish composer.json",
        "composer --timeout=5 run-script --list",
        "composer run-script --timeout=5 --list",
        "composer --list run-script",
    ] {
        let response = check(command, files());
        assert_eq!(response.decision, Decision::Allow, "{command}: {:?}", response.reasons);
    }
    for command in [
        "composer show vendor/package > /opt/report.txt",
        "composer require vendor/package",
    ] {
        let response = check(command, files());
        assert_eq!(response.decision, Decision::NeedApproval, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn cargo_fmt_checks_the_paths_of_rustfmt_sources() {
    let files = || {
        Files::default()
            .file("/workspace/Cargo.toml", "[package]\nname = 'example'\nversion = '0.1.0'\n")
            .file("/workspace/src/lib.rs", "mod implementation;\n")
            .file("/workspace/src/implementation.rs", "fn example() {}\n")
    };

    for command in ["cargo fmt", "cargo fmt --", "CARGO=/unused-cargo cargo fmt", "RUSTFMT=rustfmt cargo fmt"] {
        let response = check(command, files());
        assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    }

    let empty_include = files().file("/workspace/.cargo/config.toml", "include = []\n");
    assert_eq!(check("cargo fmt", empty_include).decision, Decision::Allow);

    let mut linked = files().file("/outside/implementation.rs", "fn example() {}\n");
    linked.links.insert(
        "/workspace/src/implementation.rs".into(),
        "/outside/implementation.rs".into(),
    );
    for response in [
        check("cargo fmt", linked),
        check("cargo fmt", files()
            .file("/workspace/src/lib.rs", "#[path = \"../../outside/implementation.rs\"] mod implementation;\n")
            .file("/outside/implementation.rs", "fn example() {}\n")),
    ] {
        assert_eq!(response.decision, Decision::NeedApproval, "{:?}", response.reasons);
        assert!(response.decision_trace.decision_proposals.iter()
            .any(|p| p.rule_id == RuleId::OutsideWorkspaceMutation), "{:?}", response.reasons);
    }
}


#[test]
fn repeated_options_and_configuration_files_preserve_order() {
    for (arguments, decision) in [
        ("-K insecure.rc --no-insecure", Decision::Allow),
        ("--no-insecure -K insecure.rc", Decision::NeedApproval),
        ("-K insecure.rc -K secure.rc", Decision::Allow),
        ("-K secure.rc -K insecure.rc", Decision::NeedApproval),
        ("--config=insecure.rc --no-insecure", Decision::Allow),
        ("-sKinsecure.rc --no-insecure", Decision::Allow),
        ("-sK insecure.rc --no-insecure", Decision::Allow),
    ] {
        let response = check(
            &format!("curl -q {arguments} https://example.test"),
            Files::default()
                .file("/workspace/insecure.rc", "insecure\n")
                .file("/workspace/secure.rc", "no-insecure\n"),
        );
        assert_eq!(response.decision, decision, "{arguments}: {response:#?}");
        assert!(parse(&response).complete, "{response:#?}");
        assert_eq!(
            tls_control(&response),
            decision == Decision::NeedApproval,
            "{response:#?}"
        );
    }
}

#[test]
fn nested_configuration_uses_command_cwd_and_literal_values() {
    let response = check(
        "curl -q -K config/main.rc https://example.test",
        Files::default()
            .file(
                "/workspace/config/main.rc",
                "config child.rc\nno-insecure\nheader \"X-Value: $HOME; $(bad)\"\n",
            )
            .file("/workspace/child.rc", "insecure\n"),
    );
    assert_eq!(response.decision, Decision::Allow, "{response:#?}");
    let evidence = parse(&response);
    assert!(evidence.complete, "{response:#?}");
    assert_eq!(evidence.files.len(), 2);
    assert_eq!(evidence.files[1].path, "/workspace/child.rc");
    assert_eq!(
        evidence
            .options
            .iter()
            .map(|o| o.option.as_str())
            .collect::<Vec<_>>(),
        ["--config", "--insecure", "--no-insecure", "--header"]
    );
    assert!(!format!("{evidence:?}").contains("$(bad)"));
}

#[test]
fn partial_and_unknown_inputs_keep_approval_and_known_effects() {
    for content in [
        "insecure\nunknown-control x\n",
        "insecure\nnext\n",
        "insecure\nurl \"bad\n",
    ] {
        let response = check(
            "curl -q -K settings.rc https://example.test",
            Files::default().file("/workspace/settings.rc", content),
        );
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
        assert!(!parse(&response).complete);
        assert!(tls_control(&response), "{response:#?}");
        assert!(
            response
                .decision_trace
                .execution_semantics
                .iter()
                .any(|s| s.operation_semantics_unresolved)
        );
    }
}

#[test]
fn missing_unavailable_or_corrupt_observations_never_become_complete() {
    for files in [
        Files::default(),
        Files {
            unavailable: true,
            ..Files::default().file("/workspace/settings.rc", "insecure\n")
        },
        Files {
            tampered: true,
            ..Files::default().file("/workspace/settings.rc", "insecure\n")
        },
    ] {
        let response = check("curl -q -K settings.rc https://example.test", files);
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
        assert!(!parse(&response).complete, "{response:#?}");
    }
}

#[test]
fn cycles_stdin_and_expansion_budgets_remain_explicit_gaps() {
    for (arguments, content) in [
        ("-K settings.rc", "config settings.rc\n"),
        ("-K -", ""),
        ("-K settings.rc", "insecure\n"),
    ] {
        let mut files = Files::default().file("/workspace/settings.rc", content);
        if content == "insecure\n" {
            files
                .files
                .insert("/workspace/settings.rc".into(), vec![b'x'; 65_537]);
        }
        let response = check(&format!("curl -q {arguments} https://example.test"), files);
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
        assert!(!parse(&response).complete);
    }
}

#[test]
fn option_operands_and_terminators_do_not_create_config_inputs() {
    for arguments in ["--output --config", "-- -K"] {
        let response = check(
            &format!("curl -q {arguments} https://example.test"),
            Files::default(),
        );
        assert!(
            !response
                .decision_trace
                .evidence
                .iter()
                .any(|e| matches!(e.kind, EvidenceKind::ToolConfigParse(_))),
            "{response:#?}"
        );
    }
    let response = check(
        "curl -q -K -k https://example.test",
        Files::default().file("/workspace/-k", "no-insecure\n"),
    );
    assert_eq!(response.decision, Decision::Allow, "{response:#?}");
    assert!(parse(&response).complete);
    assert!(!tls_control(&response));
}

#[test]
fn known_graph_content_precedes_filesystem_bytes() {
    let response = check(
        "printf 'insecure\\n' > settings.rc; curl -q -K settings.rc https://example.test",
        Files::default().file("/workspace/settings.rc", "no-insecure\n"),
    );
    assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
    assert!(parse(&response).complete, "{response:#?}");
    assert_eq!(parse(&response).files[0].source, FileContentSource::Graph);
    assert!(tls_control(&response));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn current_config_takes_precedence_between_requests() {
    let files = Files::default().file("/workspace/settings.rc", "no-insecure\n");
    let mut core = ShellQueryCore::new().with_filesystem_view(Arc::new(files));
    let write = core.check(request("printf 'insecure\\n' > settings.rc"));
    assert_eq!(write.decision, Decision::Allow);

    let mut later = request("curl -q -K settings.rc https://example.test");
    later.sequence_no = CommandSequenceNo(2);
    later.shell_state_before.filesystem_identity = ExecutionFilesystemIdentity::current_process();
    let live = core.check(later);
    assert_eq!(live.decision, Decision::Allow, "{live:#?}");
    assert_eq!(parse(&live).files[0].source, FileContentSource::SuppliedView);

    let mut same_request =
        request("printf 'insecure\\n' > settings.rc; curl -q -K settings.rc https://example.test");
    same_request.sequence_no = CommandSequenceNo(3);
    same_request.shell_state_before.filesystem_identity = ExecutionFilesystemIdentity::current_process();
    let ordered = core.check(same_request);
    assert_eq!(ordered.decision, Decision::NeedApproval, "{ordered:#?}");
    assert_eq!(parse(&ordered).files[0].source, FileContentSource::Graph);
}

#[test]
fn native_project_tools_use_known_content_from_a_preceding_command() {
    use std::fs;

    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("native-config-content-{}", std::process::id()));
    for (directory, config, old, content, invocation) in [
        (
            "maven",
            ".mvn/maven.config",
            "--unmodeled",
            "--threads=2",
            "mvn -version",
        ),
        (
            "ctest",
            "build/DartConfiguration.tcl",
            "Site: audit",
            "TimeOut: 60",
            "ctest --test-dir build -N",
        ),
        (
            "bundler",
            "Gemfile",
            "# old",
            "# new",
            "bundle exec printf OK",
        ),
        (
            "rake",
            "rakefile",
            "# old",
            "task :demo do; end",
            "RAKEOPT=--trace rake demo",
        ),
        (
            "rake-task-list",
            "rakefile",
            "# old",
            "task :demo do; end",
            "RAKEOPT=--trace rake -T '^demo'",
        ),
    ] {
        let cwd = root.join(directory);
        let config_path = cwd.join(config);
        fs::create_dir_all(config_path.parent().unwrap()).unwrap();
        fs::write(config_path, format!("{old}\n")).unwrap();
        fs::write(cwd.join("input.txt"), content).unwrap();
        if directory == "ctest" {
            fs::write(cwd.join("build/CTestTestfile.cmake"), "").unwrap();
        }
        let cwd = cwd.to_str().unwrap();
        let mut state = ShellStateSnapshot::new(cwd);
        for name in [
            "MAVEN_ARGS",
            "MAVEN_OPTS",
            "MAVEN_BASEDIR",
            "BUNDLE_GEMFILE",
            "BUNDLE_LOCKFILE",
            "RAKEOPT",
        ] {
            state = state.with_environment_observation(name, ShellEnvironmentValue::Absent);
        }
        let query = |input: &str, separator: &str| {
            ShellQueryCore::new().check(CheckRequest {
                command: format!("{input} >{config}{separator} {invocation}"),
                session_id: SessionId::new(directory),
                sequence_no: CommandSequenceNo(1),
                shell_kind: ShellKind::Bash,
                shell_state_before: state.clone(),
                workspace_root: Some(cwd.into()),
                home: Some(cwd.into()),
                runtime: RuntimeMetadata {
                    runtime_name: "test".into(),
                    tool_name: None,
                    shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
                },
            })
        };
        let known = format!("printf '%s\\n' '{content}'");
        for (input, separator, expected) in [
            (known.as_str(), ";", Decision::Allow),
            (known.as_str(), " &&", Decision::Allow),
            (known.as_str(), " ||", Decision::NeedApproval),
            ("cat input.txt", " &&", Decision::NeedApproval),
        ] {
            let result = query(input, separator);
            assert_eq!(
                result.decision, expected,
                "{input} >{config}{separator} {invocation}: {:?}",
                result.reasons
            );
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unknown_overwrites_and_namespace_mutations_cannot_use_stale_bytes() {
    for prefix in [
        "printf '%s' \"$(cat source.txt)\" > settings.rc;",
        "if test -f trigger; then printf 'insecure\\n' > settings.rc; fi;",
        "ln -sf target.rc settings.rc;",
    ] {
        let response = check(
            &format!("{prefix} curl -q -K settings.rc https://example.test"),
            Files::default().file("/workspace/settings.rc", "no-insecure\n"),
        );
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
        assert!(!parse(&response).complete, "{response:#?}");
    }
}

#[test]
fn configuration_cannot_clear_other_incompleteness_or_mutation_policy() {
    for arguments in ["--unknown-operation", "--data SAFE"] {
        let response = check(
            &format!("curl -q -K settings.rc {arguments} https://example.test"),
            Files::default().file("/workspace/settings.rc", "no-insecure\n"),
        );
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
    }
}

#[test]
fn default_configuration_uses_the_same_options_as_explicit_configuration() {
    for (variable, filename) in [
        ("XDG_CONFIG_HOME", ".curlrc"),
        ("XDG_CONFIG_HOME", "curlrc"),
        ("CURL_HOME", ".curlrc"),
        ("HOME", ".curlrc"),
    ] {
        let path = format!("/workspace/settings/{filename}");
        for (content, decision, tls) in [
            ("cacert = /certs/ca.pem\n", Decision::Allow, false),
            ("insecure\n", Decision::NeedApproval, true),
            ("output = /outside/result\n", Decision::NeedApproval, false),
        ] {
            let response = check(
                &format!("{variable}=/workspace/settings curl https://example.test"),
                Files::default().file(&path, content),
            );
            assert_eq!(response.decision, decision, "{path} {content}: {:?}", response.reasons);
            assert_eq!(tls_control(&response), tls);
            let evidence = parse(&response);
            assert!(evidence.complete, "{:?}", evidence.errors);
            assert_eq!(evidence.files[0].path, path);
        }
    }
}

#[test]
fn default_configuration_respects_search_order_and_disable() {
    let files = || Files::default()
        .file("/workspace/settings/.curlrc", "cacert /certs/ca.pem\n")
        .file("/workspace/home/.curlrc", "insecure\n");
    let response = check(
        "HOME=/workspace/home CURL_HOME=/workspace/settings curl https://example.test",
        files(),
    );
    assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    assert_eq!(parse(&response).files.len(), 1);
    assert_eq!(parse(&response).files[0].path, "/workspace/settings/.curlrc");
    let disabled = check(
        "HOME=/workspace/home curl -q https://example.test",
        Files { forbid_file_reads: true, ..files() },
    );
    assert_eq!(disabled.decision, Decision::Allow, "{:?}", disabled.reasons);
    let unavailable = check(
        "HOME=/workspace/home curl https://example.test",
        Files { unavailable: true, ..files() },
    );
    assert_eq!(unavailable.decision, Decision::NeedApproval);
    assert!(!parse(&unavailable).complete);
}

#[test]
fn separate_function_calls_keep_their_own_config_inputs() {
    let response = check(
        "f(){ curl -q -K \"$1\" https://example.test; }; f secure.rc; f insecure.rc",
        Files::default()
            .file("/workspace/secure.rc", "no-insecure\n")
            .file("/workspace/insecure.rc", "insecure\n"),
    );
    assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
    assert!(tls_control(&response), "{response:#?}");
    let inputs = response
        .decision_trace
        .evidence
        .iter()
        .filter_map(|e| match &e.kind {
            EvidenceKind::ToolConfigParse(e) => Some(e),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(inputs.len(), 2, "{response:#?}");
    assert!(inputs.iter().all(|e| e.complete), "{response:#?}");
    assert_ne!(inputs[0].files[0].path, inputs[1].files[0].path);
}

#[test]
fn configured_uploads_keep_stdin_and_state_policy() {
    let response = check(
        "printf SAFE | curl -q -K settings.rc https://example.test",
        Files::default().file("/workspace/settings.rc", "data @-\n"),
    );
    assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
    assert!(parse(&response).complete, "{response:#?}");
    assert!(
        response.decision_trace.execution_semantics.iter().any(|s| s
            .state_operations
            .iter()
            .any(|o| o.domain == StateOperationDomain::RemoteResource
                && o.operation == StateOperationKind::Mutate)),
        "{response:#?}"
    );
}

#[test]
fn runtime_argv_is_not_reparsed_before_native_operand_projection() {
    let response = check(
        "curl -q --noproxy '*' --silent --show-error --fail --connect-timeout 2 --max-time 4 -K settings.rc --output /workspace/body.txt --write-out 'VERIFY=%{ssl_verify_result}\\n' https://localhost/check",
        Files::default().file("/workspace/settings.rc", "cacert /certs/ca.pem\n"),
    );
    assert_eq!(response.decision, Decision::Allow, "{response:#?}");
    assert!(parse(&response).complete);
    assert!(
        response
            .decision_trace
            .execution_semantics
            .iter()
            .all(|s| !s.operation_semantics_unresolved)
    );
}

#[test]
fn default_options_precede_explicit_configuration() {
    let response = check(
        "CURL_HOME=/workspace/settings curl -K explicit.rc https://example.test",
        Files::default()
            .file("/workspace/explicit.rc", "no-insecure\n")
            .file("/workspace/settings/.curlrc", "insecure\n"),
    );
    assert_eq!(response.decision, Decision::Allow, "{response:#?}");
    assert!(!tls_control(&response));
    assert!(parse(&response).complete, "{response:#?}");
    assert_eq!(parse(&response).files.len(), 2);
    assert_eq!(parse(&response).files[0].path, "/workspace/settings/.curlrc");
    assert_eq!(parse(&response).files[1].path, "/workspace/explicit.rc");
}

fn check_rspec(command: &str, files: Files) -> CheckResponse {
    check_rspec_with_rubylib(command, files, ShellEnvironmentValue::Absent)
}

fn check_rspec_with_rubylib(
    command: &str,
    files: Files,
    rubylib: ShellEnvironmentValue,
) -> CheckResponse {
    ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files))
        .check_runtime(RuntimeCheckRequest {
            intent: CheckIntent::JudgeOnly,
            session_id: SessionId::new("rspec-configuration"),
            command: command.into(),
            shell_kind: ShellKind::Bash,
            shell_state_before: ShellStateSnapshot::new("/workspace")
                .with_environment_observation(
                    "HOME",
                    ShellEnvironmentValue::Present {
                        value: "/home/test".into(),
                    },
                )
                .with_environment_observation("XDG_CONFIG_HOME", ShellEnvironmentValue::Absent)
                .with_environment_observation("POSIXLY_CORRECT", ShellEnvironmentValue::Absent)
                .with_environment_observation("SPEC_OPTS", ShellEnvironmentValue::Absent)
                .with_environment_observation("RUBYLIB", rubylib),
            home: Some("/home/test".into()),
            workspace_root: Some("/workspace".into()),
            runtime: RuntimeMetadata {
                runtime_name: "test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
            },
        })
}

#[test]
fn phpunit_binds_composer_entry_and_test_options() {
    for (command, expected) in [
        ("phpunit tests/UnitTest.php", Decision::Allow),
        ("vendor/bin/phpunit --no-coverage tests/UnitTest.php", Decision::Allow),
        ("vendor/bin/phpunit --testdox --colors=never tests/UnitTest.php", Decision::Allow),
        ("./vendor/bin/phpunit --filter='testOne$|testTwo' tests/UnitTest.php tests/Feature", Decision::Allow),
        ("vendor/bin/phpunit --filter testOne tests/UnitTest.php --log-junit reports/junit.xml", Decision::Allow),
        ("vendor/bin/phpunit --log-junit=/outside/report.xml tests", Decision::NeedApproval),
        ("vendor/bin/phpunit --unknown-option tests", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/vendor/bin/phpunit", "")
            .file("/workspace/tests/UnitTest.php", "")
            .file("/workspace/tests/Feature/FeatureTest.php", "")
            .file("/workspace/reports/.keep", "");
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
    let mut files = Files::default();
    files.links.insert("/workspace/vendor/bin/phpunit".into(), "/outside/phpunit".into());
    files = files.file("/outside/phpunit", "").file("/workspace/vendor/bin/.keep", "");
    let response = check("vendor/bin/phpunit", files);
    assert_eq!(response.decision, Decision::NeedApproval, "{:?}", response.reasons);
}

#[test]
fn phpunit_result_cache_is_a_shared_regular_file() {
    let command = "phpunit a.php | tail; phpunit b.php | tail";
    let files = Files::default()
        .file("/workspace/phpunit.xml", r#"<phpunit cacheResultFile="results.cache"/>"#)
        .file("/workspace/a.php", "")
        .file("/workspace/b.php", "");
    let response = check(command, files);
    assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    for xml in [
        r#"<phpunit cacheResultFile="/outside/results.cache"/>"#,
        r#"<phpunit cacheDirectory="/outside/cache" cacheResultFile="results.cache"/>"#,
    ] {
        let response = check(command, Files::default().file("/workspace/phpunit.xml", xml));
        assert_eq!(response.decision, Decision::NeedApproval, "{:?}", response.reasons);
    }
}

#[test]
fn phpunit_uses_selected_xml_and_cli_overrides_for_output_paths() {
    for (command, expected) in [
        ("phpunit", Decision::NeedApproval),
        ("phpunit --no-coverage", Decision::NeedApproval),
        ("phpunit --no-logging", Decision::NeedApproval),
        ("phpunit --no-coverage --no-logging", Decision::Allow),
        ("phpunit --no-coverage --log-junit report.xml", Decision::Allow),
        ("phpunit --no-configuration", Decision::Allow),
        ("phpunit -c config/phpunit.xml", Decision::Allow),
        ("phpunit -c config/outside.xml", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/phpunit.xml.dist", r#"<phpunit>
                <logging><junit outputFile="/outside/junit.xml"/></logging>
                <coverage><report><html outputDirectory="/outside/coverage"/></report></coverage>
            </phpunit>"#)
            .file("/workspace/config/phpunit.xml", r#"<phpunit cacheDirectory="cache">
                <logging><junit outputFile="logs/junit.xml"/></logging>
            </phpunit>"#)
            .file("/workspace/config/outside.xml", r#"<phpunit cacheDirectory="../../outside/cache"/>"#);
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn ant_binds_build_properties_and_explicit_output_paths() {
    for (command, decision) in [
        ("ant", Decision::Allow),
        ("ant -q -Dtest.name=unit -f project/build.xml test", Decision::Allow),
        ("ant -projecthelp -buildfile project/build.xml", Decision::Allow),
        ("ant -logfile project/build.log test", Decision::Allow),
        ("ant -logfile /outside/build.log test", Decision::NeedApproval),
        ("ant -f /outside/build.xml test", Decision::NeedApproval),
    ] {
        let files = Files::default().file("/workspace/project/build.xml", "<project/>");
        let response = check(command, files);
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn pnpm_checks_native_script_child_and_destination_boundaries() {
    for (command, decision) in [
        ("pnpm --version", Decision::Allow),
        ("pnpm install --frozen-lockfile", Decision::Allow),
        ("pnpm --filter=app run test", Decision::Allow),
        ("pnpm run test --runner-flag", Decision::Allow),
        ("pnpm test --runner-flag", Decision::Allow),
        (r#"printf '%s' '{"scripts":{"test":"printf ok"}}' > package.json; pnpm test --runner-flag"#, Decision::Allow),
        ("pnpm exec printf '%s' --runner-flag", Decision::Allow),
        ("pnpm exec tee /outside/log", Decision::NeedApproval),
        ("pnpm --filter=app exec tee sibling.log", Decision::NeedApproval),
        ("pnpm --dir /outside install --lockfile-only", Decision::NeedApproval),
        ("pnpm install --store-dir=/outside/store", Decision::NeedApproval),
        ("pnpm install --global", Decision::NeedApproval),
    ] {
        let response = check(command, Files::default());
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
    let response = check(
        "pnpm run report",
        Files::default().file(
            "/workspace/package.json",
            r#"{"scripts":{"report":"printf ok > /outside/report"}}"#,
        ),
    );
    assert_eq!(response.decision, Decision::NeedApproval, "{:?}", response.reasons);
    for (command, decision) in [
        ("pnpm run test", Decision::NeedApproval),
        ("pnpm run --config.enable-pre-post-scripts=false test", Decision::Allow),
        ("pnpm --config.enable-pre-post-scripts=false run test", Decision::Allow),
    ] {
        let response = check(
            command,
            Files::default().file(
                "/workspace/package.json",
                r#"{"scripts":{"pretest":"printf ok > /outside/report","test":"true"}}"#,
            ),
        );
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn maven_jvm_resource_settings_do_not_require_approval() {
    for (command, jvm_config, expected) in [
        ("MAVEN_OPTS='-Xmx512m -XX:+UseSerialGC' mvn -version", "", Decision::Allow),
        ("env true; mvn -version", "-XX:+UseG1GC\n-XX:-UseParallelGC\n", Decision::Allow),
        ("mvn -version", "-javaagent:agent.jar", Decision::NeedApproval),
        ("MAVEN_OPTS=-javaagent:agent.jar mvn -version", "", Decision::NeedApproval),
    ] {
        let files = Files::default().file("/workspace/.mvn/jvm.config", jvm_config);
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn maven_binds_java_module_options_in_both_launcher_sources() {
    for (options, expected) in [
        ("--add-exports java.base/java.lang=app.module", Decision::Allow),
        ("--add-exports=java.base/java.util=one,two", Decision::Allow),
        ("--add-opens java.base/java.time=ALL-UNNAMED", Decision::Allow),
        ("--add-opens=java.base/java.nio=app.module", Decision::Allow),
        ("-Xmx1g --add-opens a/b=c -XX:+UseG1GC --add-exports=d/e=f", Decision::Allow),
        ("--add-exports a/b=c --add-opens", Decision::NeedApproval),
        ("--add-exports=", Decision::NeedApproval),
        ("--add-opens -javaagent:agent.jar", Decision::NeedApproval),
        ("--add-opens a/b=c -javaagent:agent.jar", Decision::NeedApproval),
        ("-jar app.jar --add-exports a/b=c", Decision::NeedApproval),
        ("--add-opens a/b=c Main", Decision::NeedApproval),
    ] {
        let files = Files::default().file("/workspace/.mvn/jvm.config", options);
        let from_file = check("mvn -version", files);
        assert_eq!(from_file.decision, expected, "{options}: {:?}", from_file.reasons);
        let command = format!("MAVEN_OPTS='{options}' mvn -version");
        let from_env = check(&command, Files::default());
        assert_eq!(from_env.decision, expected, "{command}: {:?}", from_env.reasons);
    }
    for (command, expected) in [
        ("mvn -q test", Decision::Allow),
        ("mvn -q test --log-file /outside/report", Decision::NeedApproval),
    ] {
        let files = Files::default().file(
            "/workspace/.mvn/jvm.config",
            "--add-exports a/b=c\r\n--add-opens d/e=f\n--add-opens g/h=i\n",
        );
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn javac_compilation_checks_explicit_processors_and_output_paths() {
    for (command, expected) in [
        ("javac -cp lib.jar -d classes Example.java", Decision::Allow),
        ("javac --class-path=processors -d classes Example.java", Decision::Allow),
        ("CLASSPATH=lib.jar javac -d classes Example.java", Decision::Allow),
        ("javac -processor Custom -d classes Example.java", Decision::NeedApproval),
        ("javac -processorpath lib.jar -d classes Example.java", Decision::NeedApproval),
        ("javac --processor-path=processors -d classes Example.java", Decision::NeedApproval),
        ("javac -proc:only -d classes Example.java", Decision::NeedApproval),
        ("javac -proc:none -proc:full -d classes Example.java", Decision::NeedApproval),
        ("javac -proc:full -proc:none -d classes Example.java", Decision::Allow),
        ("javac -cp lib.jar -d /outside Example.java", Decision::NeedApproval),
        ("javac -cp lib.jar -s /outside Example.java", Decision::NeedApproval),
        ("javac -cp lib.jar -h /outside Example.java", Decision::NeedApproval),
        ("javac -cp lib.jar -Xstdout /outside/log Example.java", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/Example.java", "class Example {}")
            .file("/workspace/lib.jar", "")
            .file("/workspace/processors/META-INF/services/javax.annotation.processing.Processor", "Custom");
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn javac_print_types_does_not_generate_compilation_outputs() {
    for (command, expected) in [
        ("javac -Xprint -cp classes -d /outside -s /outside -h /outside Example.java", Decision::Allow),
        ("javac -Xprint java.lang.String", Decision::Allow),
        ("javac -Xprint -cp with-plugin Example.java", Decision::NeedApproval),
        ("javac -Xprint -Xplugin:custom Example.java", Decision::NeedApproval),
        ("javac -Xprint -Xstdout /outside/diagnostics Example.java", Decision::NeedApproval),
        ("javac -Xprint -proc:none -d /outside Example.java", Decision::NeedApproval),
        ("javac -proc:none -d /outside Example.java", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/Example.java", "class Example {}")
            .file("/workspace/classes/Example.class", "")
            .file("/workspace/with-plugin/META-INF/services/com.sun.source.util.Plugin", "Plugin");
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn mvnd_reuses_maven_build_binding_and_separates_daemon_control() {
    for (command, decision) in [
        ("mvnd --version", Decision::Allow),
        ("mvnd --status", Decision::Allow),
        ("mvnd --stop", Decision::NeedApproval),
        ("mvn --status", Decision::NeedApproval),
        ("mvnd -q -DskipTests package", Decision::Allow),
        ("mvnd -l /outside/daemon.log test", Decision::NeedApproval),
    ] {
        let response = check(command, Files::default().file("/workspace/pom.xml", "<project/>"));
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn node_test_runners_bind_filters_and_check_explicit_effects() {
    for (command, expected) in [
        ("karma start karma.conf.js --single-run --grep='suite|group'", Decision::Allow),
        ("karma start /outside/karma.conf.js --single-run", Decision::NeedApproval),
        ("jest --runTestsByPath tests/suite.js -t 'a test' --verbose", Decision::Allow),
        ("jest --outputFile=/outside/report.json --silent", Decision::Allow),
        ("jest --json --outputFile=/outside/report.json tests/suite.js", Decision::NeedApproval),
        ("jest --config /outside/jest.config.js", Decision::NeedApproval),
        ("mocha tests/suite.js -R tap -g 'a test'", Decision::Allow),
        ("mocha -R tap -O output=/outside/results tests/suite.js", Decision::Allow),
        ("mocha -R xunit -O output=/outside/results tests/suite.js", Decision::NeedApproval),
        ("mocha -R xunit -O suiteName=unit,output=/outside/results tests/suite.js", Decision::NeedApproval),
        ("mocha --require /outside/setup.js tests/suite.js", Decision::NeedApproval),
        ("qunit tests/suite.js -f '/one|two/i'", Decision::Allow),
        ("qunit --require /outside/setup.js tests/suite.js", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/karma.conf.js", "")
            .file("/workspace/tests/suite.js", "")
            .file("/outside/karma.conf.js", "")
            .file("/outside/jest.config.js", "")
            .file("/outside/setup.js", "");
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn executable_links_reuse_the_resolved_profile_with_the_original_arguments() {
    for (command, target, expected) in [
        ("bin/python --version", "/usr/bin/python3", Decision::Allow),
        ("bin/python demo.py", "/usr/bin/python3", Decision::Allow),
        ("bin/python -c 'print(1)'", "/usr/bin/python3", Decision::NeedApproval),
        ("bin/python demo.py > /outside/log", "/usr/bin/python3", Decision::NeedApproval),
        ("bin/python --version", "/outside/custom/python", Decision::NeedApproval),
        ("bin/python --version", "/usr/bin/tee", Decision::NeedApproval),
    ] {
        let mut files = Files::default().file(target, "").file("/workspace/demo.py", "")
            .file("/workspace/bin/other", "");
        files.links.insert("/workspace/bin/python".into(), target.into());
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command} -> {target}: {:?}", response.reasons);
    }
}

#[test]
fn pnpm_shorthand_preserves_project_scripts_and_forwards_test_options() {
    for (command, manifest, expected) in [
        ("pnpm vitest run src/demo.test.ts -t sample", "{}", Decision::Allow),
        ("pnpm --reporter=append-only vitest run", "{}", Decision::Allow),
        ("pnpm --loglevel warn vitest run", "{}", Decision::Allow),
        ("pnpm -C . vitest run", "{}", Decision::Allow),
        ("pnpm --reporter=silent vitest run --outputFile=/outside/log", "{}", Decision::NeedApproval),
        ("pnpm --filter app vitest run", "{}", Decision::NeedApproval),
        ("pnpm --recursive vitest run", "{}", Decision::NeedApproval),
        ("pnpm vitest run --outputFile=/outside/log", "{}", Decision::NeedApproval),
        ("pnpm vitest --run --outputFile /outside/log", "{}", Decision::NeedApproval),
        ("pnpm vitest run", r#"{"scripts":{"vitest":"printf test > /outside/result"}}"#, Decision::NeedApproval),
        ("pnpm vitest run", "{", Decision::NeedApproval),
    ] {
        let response = check(command, Files::default().file("/workspace/package.json", manifest));
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn pnpm_shorthand_uses_the_selected_package_for_scripts_and_report_paths() {
    let script = r#"{"scripts":{"vitest":"printf test > /outside/result"}}"#;
    for (command, root, child, expected) in [
        ("pnpm -C app vitest run", script, "{}", Decision::Allow),
        ("pnpm --dir=app --loglevel=warn vitest run", "{}", script, Decision::NeedApproval),
        ("pnpm --dir app vitest run --outputFile ../report", "{}", "{}", Decision::Allow),
        ("pnpm -C app vitest run --outputFile ../../report", "{}", "{}", Decision::NeedApproval),
    ] {
        let files = Files::default()
            .file("/workspace/package.json", root)
            .file("/workspace/app/package.json", child);
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn node_package_bins_forward_argv_and_yarn_projects_keep_script_precedence() {
    let cases = [
        ("npx karma start karma.conf.js --single-run --grep=suite", "{}", Decision::Allow),
        ("npx jest --json --outputFile=/outside/report.json", "{}", Decision::NeedApproval),
        ("timeout 5s npx mocha -R xunit -O output=/outside/report.xml", "{}", Decision::NeedApproval),
        ("npx qunit -f '/one|two/i' tests/suite.js", "{}", Decision::Allow),
        ("yarn jest --json --outputFile=/outside/report.json", "{}", Decision::NeedApproval),
        ("yarn jest --json --outputFile=/outside/report.json", r#"{"scripts":{"jest":"printf ok"}}"#, Decision::Allow),
        ("yarn jest", r#"{"scripts":{"jest":"printf ok > /outside/report.json"}}"#, Decision::NeedApproval),
    ];
    for (command, manifest, expected) in cases {
        let files = Files::default()
            .file("/workspace/package.json", manifest)
            .file("/workspace/karma.conf.js", "")
            .file("/workspace/tests/suite.js", "");
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn attached_glob_filters_preserve_option_ownership() {
    let cases = [
        ("karma start karma.conf.js --grep=unit/*.js --single-run", Decision::Allow),
        ("npx karma start karma.conf.js --grep=ui/**.js --single-run 2>&1 | tail -5", Decision::Allow),
        ("vitest run --testNamePattern=spec* --silent", Decision::Allow),
        ("karma start /outside/config.js --grep=unit/*.js", Decision::NeedApproval),
        ("karma start karma.conf.js --grep=unit/*.js > /outside/report", Decision::NeedApproval),
        ("vitest run --testNamePattern=spec* --outputFile=/outside/report", Decision::NeedApproval),
        ("vitest run --reporter=custom*", Decision::NeedApproval),
        ("karma start karma.conf.js --base-path=../*/test", Decision::NeedApproval),
        ("karma start karma.conf.js --gre*=value", Decision::NeedApproval),
    ];
    for (command, expected) in cases {
        let files = Files::default().file("/workspace/karma.conf.js", "");
        let response = check(command, files);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn vitest_reporters_preserve_output_and_code_effects() {
    for (args, expected) in [
        ("run --reporter=dot", Decision::Allow),
        ("--run --reporter default --reporter dot", Decision::Allow),
        ("run --reporter=json --outputFile results.json", Decision::Allow),
        ("run --reporter dot --outputFile=/outside/report", Decision::NeedApproval),
        ("run --reporter /outside/custom-reporter.js", Decision::NeedApproval),
        ("run --reporter", Decision::NeedApproval),
    ] {
        let response = check(&format!("npx vitest {args}"), Files::default());
        assert_eq!(response.decision, expected, "{args}: {:?}", response.reasons);
    }
}

#[test]
fn snapshot_updates_check_inline_and_external_writes() {
    for command in [
        "npx vitest run suite/example.test.ts -u",
        "vitest --run --update suite/example.test.ts",
        "yarn jest suite/example.test.ts -u",
        "jest --runTestsByPath suite/example.test.ts --updateSnapshot",
        "npx jest --update-snapshot suite/example.test.ts",
    ] {
        let files = || {
            let mut view = Files::default()
                .file("/workspace/package.json", "{}")
                .file("/workspace/suite/example.test.ts", "")
                .file("/workspace/suite/__snapshots__/example.test.ts.snap", "")
                .file("/outside/target", "");
            view.links.insert("/workspace/suite/__snapshots__/other.snap".into(), "/outside/target".into());
            view
        };
        let response = check(command, files());
        assert_eq!(response.decision, Decision::Allow, "{command}: {:?}", response.reasons);
        for file in ["suite/example.test.ts", "suite/__snapshots__/example.test.ts.snap"] {
            let path = format!("/workspace/{file}");
            assert!(response.decision_trace.path_targets.iter().any(|target| {
                target.operation == PathTargetOperation::Write
                    && target.lexical.concrete_path() == Some(path.as_str())
            }), "{command}: missing write to {path}");
        }
        for link in ["suite/example.test.ts", "suite/__snapshots__", "suite/__snapshots__/example.test.ts.snap"] {
            let mut view = files();
            view.links.insert(format!("/workspace/{link}"), "/outside/target".into());
            let response = check(command, view);
            assert_eq!(response.decision, Decision::NeedApproval, "{command}: {link}");
        }
    }
    for command in [
        "vitest run suite/example.ts /outside/other.ts -u",
        "jest -u ../other.test.js",
        "jest -u suite/example.ts --json --outputFile=/outside/report.json",
        "vitest run -u suite/example.ts --outputFile /outside/report.json",
    ] {
        let files = Files::default()
            .file("/workspace/suite/example.ts", "")
            .file("/outside/other.ts", "")
            .file("/other.test.js", "");
        let response = check(command, files);
        assert_eq!(response.decision, Decision::NeedApproval, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn jest_inspection_skips_snapshot_writes_but_keeps_explicit_output() {
    for command in [
        "jest --listTests -u",
        "jest --updateSnapshot --showConfig",
        "npx jest --listTests suite/example.test.ts --update-snapshot",
        "jest --showConfig -u --runTestsByPath suite/example.test.ts",
        "jest -u --listTests --findRelatedTests src/math.ts",
    ] {
        let files = Files::default()
            .file("/workspace/suite/example.test.ts", "")
            .file("/workspace/src/math.ts", "");
        let response = check(command, files);
        assert_eq!(response.decision, Decision::Allow, "{command}: {:?}", response.reasons);
        assert!(!response.decision_trace.path_targets.iter().any(|target| {
            target.operation == PathTargetOperation::Write
        }), "{command}");
    }
    let response = check(
        "jest --listTests -u --json --outputFile=/outside/report.json",
        Files::default(),
    );
    assert_eq!(response.decision, Decision::NeedApproval);
    assert!(response.decision_trace.path_targets.iter().any(|target| {
        target.operation == PathTargetOperation::Write
            && target.lexical.concrete_path() == Some("/outside/report.json")
    }));
}

#[test]
fn snapshot_filters_are_not_write_targets() {
    for command in [
        "jest --findRelatedTests src/math.ts -u",
        "jest -u 'example.*'",
        "vitest run -u",
        "vitest run -u example",
    ] {
        let response = check(command, Files::default().file("/workspace/src/math.ts", ""));
        assert_eq!(response.decision, Decision::NeedApproval, "{command}");
        let writes: Vec<_> = response.decision_trace.path_targets.iter()
            .filter(|target| target.operation == PathTargetOperation::Write)
            .map(|target| target.lexical.concrete_path())
            .collect();
        assert_eq!(writes, [None], "{command}");
    }
}

#[test]
fn rspec_config_uses_the_same_binding_as_cli_options() {
    let files = Files::default()
        .file("/workspace/.rspec", "require 'rspec/core/rake_task'\n\nRSpec::Core::RakeTask.new(:spec)\n--default-path ./\n--require './support files/helper'\n--color\n--format=d\n")
        .file("/workspace/support files/helper.rb", "")
        .file("/workspace/spec/demo_spec.rb", "");
    let response = check_rspec("rspec spec/demo_spec.rb", files);
    assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    assert!(parse(&response).complete, "{:?}", parse(&response));
    let trace = format!("{:?}", response.decision_trace.path_targets);
    assert!(
        trace.contains("/workspace/support files/helper.rb"),
        "{trace}"
    );
    assert!(!trace.contains("rspec/core/rake_task"));
}

#[test]
fn rspec_config_keeps_output_boundaries_and_applies_source_precedence() {
    for (command, expected) in [
        ("rspec spec/demo_spec.rb", Decision::NeedApproval),
        ("rspec --format d spec/demo_spec.rb", Decision::Allow),
        (
            "rspec --options ./local-options spec/demo_spec.rb",
            Decision::Allow,
        ),
        (
            "rspec spec/demo_spec.rb --out /opt/results.txt",
            Decision::NeedApproval,
        ),
    ] {
        let files = Files::default()
            .file("/workspace/.rspec", "--out /opt/results.txt\n")
            .file("/workspace/local-options", "--format d\n")
            .file("/workspace/spec/demo_spec.rb", "");
        let response = check_rspec(command, files);
        assert_eq!(
            response.decision, expected,
            "{command}: {:?}",
            response.reasons
        );
        assert!(parse(&response).complete, "{:?}", parse(&response));
    }
}

#[test]
fn rspec_reads_the_configuration_at_its_invocation() {
    for (command, expected) in [
        (
            "printf '%s\\n' --color >link.rc && rspec --options link.rc spec/demo_spec.rb",
            Decision::Allow,
        ),
        (
            "rspec --options options.rc spec/demo_spec.rb; printf '%s\\n' --color >options.rc",
            Decision::Allow,
        ),
        (
            "rspec --options options.rc spec/demo_spec.rb & printf '%s\\n' --color >options.rc",
            Decision::NeedApproval,
        ),
    ] {
        let mut files = Files::default()
            .file("/workspace/options.rc", "--color\n")
            .file("/workspace/spec/demo_spec.rb", "");
        files.links.insert("/workspace/link.rc".into(), "options.rc".into());
        let response = check_rspec(command, files);
        assert_eq!(
            response.decision, expected,
            "{command}: {:?}",
            response.reasons
        );
    }
}

#[test]
fn rspec_configuration_leaves_unobservable_effects_pending() {
    for content in ["<%= 'dynamic' %>\n", "--require ./missing\n", "--format\n"] {
        let files = Files::default()
            .file("/workspace/.rspec", content)
            .file("/workspace/spec/demo_spec.rb", "");
        let response = check_rspec("rspec spec/demo_spec.rb", files);
        assert_eq!(
            response.decision,
            Decision::NeedApproval,
            "{content:?}: {:?}",
            response.reasons
        );
        assert!(!parse(&response).complete);
    }
}

#[test]
fn rspec_require_checks_the_ruby_file_selected_through_a_symlink() {
    let mut files = Files::default()
        .file("/workspace/.rspec", "--require ./support\n")
        .file("/workspace/spec/demo_spec.rb", "")
        .file("/opt/library.rb", "");
    files
        .links
        .insert("/workspace/support.rb".into(), "/opt/library.rb".into());
    let response = check_rspec("rspec spec/demo_spec.rb", files);
    assert_eq!(
        response.decision,
        Decision::NeedApproval,
        "{:?}",
        response.reasons
    );
    assert!(parse(&response).complete, "{:?}", parse(&response));
    assert!(
        response
            .reasons
            .iter()
            .any(|reason| reason.contains("/opt/library.rb")),
        "{:?}",
        response.reasons
    );
}

#[test]
fn rspec_requires_follow_the_project_load_order() {
    for (default_path, decision, selected) in [
        ("spec", Decision::Allow, "/workspace/spec/setup.rb"),
        ("tests", Decision::NeedApproval, "/opt/setup.rb"),
    ] {
        let mut files = Files::default()
            .file("/workspace/.rspec", "--require setup\n-I extras\n")
            .file("/workspace/spec/setup.rb", "")
            .file("/workspace/lib/setup.rb", "")
            .file("/workspace/extras/setup.rb", "")
            .file("/workspace/tests/demo_spec.rb", "")
            .file("/opt/setup.rb", "");
        files.links.insert("/workspace/tests/setup.rb".into(), "/opt/setup.rb".into());
        let response = check_rspec(
            &format!("rspec --default-path {default_path} tests/demo_spec.rb"),
            files,
        );
        assert_eq!(response.decision, decision, "{:?}", response.reasons);
        assert!(parse(&response).complete, "{:?}", parse(&response).errors);
        assert!(format!("{:?}", response.decision_trace.path_targets).contains(selected));
    }
}

#[test]
fn rspec_require_uses_later_include_paths_first() {
    let files = Files::default()
        .file("/workspace/.rspec", "--require setup.rb\n-I old\n")
        .file("/workspace/old/setup.rb", "")
        .file("/workspace/new/setup.rb", "")
        .file("/workspace/spec/demo_spec.rb", "");
    let response = check_rspec("rspec -I empty:new spec/demo_spec.rb", files);
    assert_eq!(response.decision, Decision::Allow, "{response:#?}");
    assert!(parse(&response).complete, "{response:#?}");
    let targets = format!("{:?}", response.decision_trace.path_targets);
    assert!(targets.contains("/workspace/new/setup.rb"));
    assert!(!targets.contains("/workspace/old/setup.rb"));
}

#[test]
fn rspec_include_path_does_not_depend_on_an_unused_rubylib() {
    let files = Files::default()
        .file("/workspace/extra/setup.rb", "")
        .file("/workspace/ordinary-file", "")
        .file("/workspace/tests/demo_spec.rb", "");
    let response = check_rspec_with_rubylib(
        "rspec -I extra:ordinary-file --require setup tests/demo_spec.rb",
        files,
        ShellEnvironmentValue::Unknown,
    );
    assert_eq!(response.decision, Decision::Allow, "{:?}", response.reasons);
    assert!(parse(&response).complete, "{:?}", parse(&response).errors);
    assert!(format!("{:?}", response.decision_trace.path_targets).contains("/workspace/extra/setup.rb"));
}

#[test]
fn rspec_comments_and_operands_do_not_turn_into_options() {
    let files = Files::default()
        .file(
            "/workspace/.rspec",
            "# Example: --out documentation.txt\n--color\n",
        )
        .file("/workspace/spec/demo_spec.rb", "");
    let result = check_rspec("rspec --tty --out '--tty' spec/demo_spec.rb", files);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let outputs: Vec<_> = result
        .decision_trace
        .path_targets
        .iter()
        .filter(|fact| fact.operation == PathTargetOperation::Write)
        .filter_map(|fact| fact.lexical.concrete_path())
        .collect();
    assert_eq!(outputs, ["/workspace/--tty"]);
}

#[test]
fn rubocop_checks_configured_cache_paths_only_when_caching_is_enabled() {
    for (root, command, expected, output) in [
        (
            "cache",
            "rubocop demo.rb",
            Decision::Allow,
            Some("/workspace/cache/rubocop_cache"),
        ),
        (
            "/opt/cache",
            "rubocop demo.rb",
            Decision::NeedApproval,
            Some("/opt/cache/rubocop_cache"),
        ),
        (
            "/opt/cache",
            "rubocop --cache false demo.rb",
            Decision::Allow,
            None,
        ),
        (
            "cache",
            "rubocop --no-server --cache false demo.rb",
            Decision::Allow,
            Some("/workspace/cache/rubocop_cache/server/workspace"),
        ),
        (
            "/opt/cache",
            "rubocop --no-server --cache false demo.rb",
            Decision::NeedApproval,
            Some("/opt/cache/rubocop_cache/server/workspace"),
        ),
        (
            "/opt/cache",
            "rubocop --no-server --cache-root cache --cache false demo.rb",
            Decision::Allow,
            Some("/workspace/cache/rubocop_cache/server/workspace"),
        ),
    ] {
        let files = Files::default()
            .file(
                "/workspace/.rubocop.yml",
                &format!("AllCops:\n  CacheRootDirectory: {root}\n"),
            )
            .file("/workspace/demo.rb", "");
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{:?}", result.reasons);
        let outputs: Vec<_> = result
            .decision_trace
            .path_targets
            .iter()
            .filter(|fact| fact.operation == PathTargetOperation::Write)
            .filter_map(|fact| fact.lexical.concrete_path())
            .collect();
        assert_eq!(outputs, output.into_iter().collect::<Vec<_>>());
    }
}

#[test]
fn rubocop_no_server_uses_the_nearest_project_cache() {
    let command = "cd project/spec && rubocop --no-server --cache false --cache-root /workspace/cache demo.rb";
    let files = Files::default()
        .file("/workspace/Gemfile", "")
        .file("/workspace/project/gems.rb", "")
        .file("/workspace/project/spec/demo.rb", "");
    let result = check(command, files);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let outputs: Vec<_> = result.decision_trace.path_targets.iter()
        .filter(|fact| fact.operation == PathTargetOperation::Write)
        .filter_map(|fact| fact.lexical.concrete_path())
        .collect();
    assert_eq!(outputs, ["/workspace/cache/rubocop_cache/server/workspace+project"]);
}

#[test]
fn rubocop_stdin_keeps_filename_metadata_separate_from_writes() {
    for (command, expected, output) in [
        ("rubocop --stdin demo.rb < input.rb", Decision::Allow, None),
        ("rubocop --stdin=demo.rb -a < input.rb", Decision::Allow, None),
        ("rubocop -sdemo.rb < input.rb", Decision::Allow, None),
        (
            "rubocop -s demo.rb --out /opt/report.txt < input.rb",
            Decision::NeedApproval,
            Some("/opt/report.txt"),
        ),
        (
            "rubocop --stdin demo.rb < input.rb > /opt/report.txt",
            Decision::NeedApproval,
            Some("/opt/report.txt"),
        ),
    ] {
        let files = Files::default()
            .file("/workspace/input.rb", "puts 'hello'\n")
            .file("/workspace/.rubocop.yml", "AllCops:\n  CacheRootDirectory: /opt/cache\n")
            .file("/opt/placeholder", "");
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
        let writes: Vec<_> = result
            .decision_trace
            .path_targets
            .iter()
            .filter(|fact| fact.operation == PathTargetOperation::Write)
            .filter_map(|fact| fact.lexical.concrete_path())
            .collect();
        assert_eq!(writes, output.into_iter().collect::<Vec<_>>(), "{command}");
    }
}

#[test]
fn wget_uses_the_configured_directory_for_default_downloads() {
    for (command, expected, target) in [
        ("WGETRC=local.rc wget https://example.test/archive", Decision::Allow, "/workspace/my files/archive"),
        ("wget --config=remote.rc https://example.test/archive", Decision::NeedApproval, "/external/archive"),
        ("HOME=/home/test wget https://example.test/archive", Decision::NeedApproval, "/home/test/downloads/archive"),
        ("WGETRC=remote.rc wget --check-certificate https://example.test/archive", Decision::NeedApproval, "/external/archive"),
        ("WGETRC=remote.rc wget -P ./cache https://example.test/archive", Decision::Allow, "/workspace/cache/archive"),
        ("WGETRC=local.rc wget --directory-prefix=/external https://example.test/archive", Decision::NeedApproval, "/external/archive"),
        ("WGETRC=remote.rc wget -O saved https://example.test/archive", Decision::Allow, "/workspace/saved"),
        ("WGETRC=remote.rc wget --no-config https://example.test/archive", Decision::Allow, "/workspace/archive"),
        ("WGETRC=absent.rc wget https://example.test/archive", Decision::Allow, "/workspace/archive"),
        ("url=https://example.test/archive; WGETRC=remote.rc wget \"$url\"", Decision::NeedApproval, "/external/archive"),
    ] {
        let files = Files::default()
            .file("/workspace/local.rc", "dir_prefix = /external\ndir-prefix = my files\n")
            .file("/workspace/remote.rc", "dir_prefix = /external\n")
            .file("/home/test/.wgetrc", "dir_prefix = ~/downloads\n")
            .file("/workspace/my files/present", "")
            .file("/workspace/cache/present", "")
            .file("/external/present", "");
        let result = check(command, files);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
        let writes: Vec<_> = result.decision_trace.path_targets.iter()
            .filter(|p| p.operation == PathTargetOperation::Write)
            .filter_map(|p| p.spelling.as_deref())
            .collect();
        assert_eq!(writes, [target], "{command}");
    }
}

#[test]
fn wget_binds_the_effective_post_file_as_a_request_input() {
    for (command, source) in [
        ("WGETRC=options wget https://example.test/data", Some("/workspace/my data")),
        ("wget --config=options -O - --check-certificate https://example.test/data", Some("/workspace/my data")),
        ("HOME=/home/test wget https://example.test/data", Some("/home/test/payload")),
        ("WGETRC=options wget http://127.0.0.1/data", None),
        ("WGETRC=options wget --post-file=other https://example.test/data", Some("/workspace/other")),
        ("WGETRC=options wget --post-file other https://example.test/data", Some("/workspace/other")),
        ("WGETRC=options wget --no-config https://example.test/data", None),
        ("WGETRC=missing wget https://example.test/data", None),
    ] {
        let files = Files::default()
            .file("/workspace/options", "post_file = other\nPostFile = my data\n")
            .file("/workspace/my data", "first")
            .file("/workspace/other", "second")
            .file("/home/test/.wgetrc", "post_file = ~/payload\n")
            .file("/home/test/payload", "third");
        let result = check(command, files);
        let input = result.decision_trace.evidence.iter().find_map(|e| match &e.kind {
            EvidenceKind::NetworkUpload(upload) => upload.local_source.as_deref(),
            _ => None,
        });
        assert_eq!(input, source, "{command}: {:?}", result.reasons);
        let expected = if source.is_some() { Decision::NeedApproval } else { Decision::Allow };
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn wget_combines_post_file_with_independent_download_and_tls_settings() {
    let result = check(
        "printf 'post_file = data\\ndir_prefix = /external\\ncheck_certificate = off\\n' > options && WGETRC=options wget https://example.test/file",
        Files::default().file("/external/present", "").file("/workspace/data", "content"),
    );
    assert!(parse(&result).complete);
    assert!(tls_control(&result));
    assert!(result.decision_trace.findings.iter().any(|f| f.rule_id == RuleId::NetworkUpload));
    assert!(result.decision_trace.path_targets.iter().any(|p| {
        p.operation == PathTargetOperation::Write && p.spelling.as_deref() == Some("/external/file")
    }));
}

#[test]
fn wget_applies_the_directory_from_an_earlier_write() {
    let result = check(
        "printf 'dir_prefix = /external\\n' > settings && WGETRC=settings wget https://example.test/file",
        Files::default().file("/external/present", ""),
    );
    assert_eq!(result.decision, Decision::NeedApproval);
    assert!(result.decision_trace.path_targets.iter().any(|p| {
        p.operation == PathTargetOperation::Write && p.spelling.as_deref() == Some("/external/file")
    }));
}

#[test]
fn wget_directory_and_certificate_overrides_are_independent() {
    for (flags, disabled, decision) in [
        ("-P .", true, Decision::NeedApproval),
        ("--check-certificate", false, Decision::NeedApproval),
        ("--check-certificate -P .", false, Decision::Allow),
        ("--check-certificate --spider", false, Decision::Allow),
        ("--check-certificate -O -", false, Decision::Allow),
    ] {
        let files = Files::default()
            .file("/workspace/options", "check_certificate=off\ndir_prefix=/external\n")
            .file("/external/present", "");
        let command = format!("WGETRC=options wget {flags} https://example.test/data");
        let result = check(&command, files);
        assert_eq!(tls_control(&result), disabled, "{command}");
        assert_eq!(result.decision, decision, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn wget_checks_the_effective_certificate_setting() {
    let files = || {
        Files::default()
            .file("/workspace/settings.wgetrc", "check_certificate = off\n")
            .file("/workspace/strict.wgetrc", "check_certificate = off\ncheck-certificate = on\n")
            .file("/home/test/.wgetrc", "check_certificate = off\n")
    };
    for (command, disabled) in [
        ("WGETRC=settings.wgetrc wget --no-hsts https://example.test/file", true),
        ("WGETRC=strict.wgetrc wget --no-hsts https://example.test/file", false),
        ("WGETRC=missing.wgetrc wget --no-hsts https://example.test/file", false),
        ("WGETRC=settings.wgetrc wget --no-hsts --check-certificate https://example.test/file", false),
        ("WGETRC=settings.wgetrc wget --no-hsts --no-config https://example.test/file", false),
        ("WGETRC=settings.wgetrc wget --no-hsts -O --no-config https://example.test/file", true),
        ("wget --no-hsts --config settings.wgetrc --no-config https://example.test/file", true),
        ("wget --no-hsts --no-config --config settings.wgetrc https://example.test/file", false),
        ("wget --no-hsts --config=strict.wgetrc --config=settings.wgetrc https://example.test/file", false),
        ("HOME=/home/test wget --no-hsts https://example.test/file", true),
        ("WGETRC=settings.wgetrc wget --version", false),
        ("printf 'check_certificate = off\n' > new.wgetrc && WGETRC=new.wgetrc wget --no-hsts https://example.test/file", true),
        ("WGETRC=settings.wgetrc wget --no-hsts https://example.test/file > settings.wgetrc", false),
        ("printf 'check_certificate = off\n' > new.wgetrc && WGETRC=new.wgetrc wget --no-hsts https://example.test/file > new.wgetrc", false),
    ] {
        let response = check(command, files());
        let decision = if disabled { Decision::NeedApproval } else { Decision::Allow };
        assert_eq!(tls_control(&response), disabled, "{command}: {:?}", response.reasons);
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
}
