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
        .check(CheckRequest {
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
        })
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
fn both_xdg_spellings_and_home_defaults_require_approval_without_content_reads() {
    for (variable, filename) in [
        ("XDG_CONFIG_HOME", ".curlrc"),
        ("XDG_CONFIG_HOME", "curlrc"),
        ("CURL_HOME", ".curlrc"),
        ("HOME", ".curlrc"),
    ] {
        let path = format!("/workspace/settings/{filename}");
        let files = Files {
            forbid_file_reads: true,
            ..Files::default().file(&path, "")
        };
        let response = check(
            &format!("{variable}=/workspace/settings curl https://example.test"),
            files,
        );
        assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
        assert!(
            response
                .decision_trace
                .evidence
                .iter()
                .any(|e| matches!(&e.kind,
            EvidenceKind::ToolConfigInput(input) if input.status == ToolConfigInputStatus::Opaque
                && input.resolved_path.as_deref() == Some(&path)))
        );
        assert!(
            !response
                .decision_trace
                .evidence
                .iter()
                .any(|e| matches!(&e.kind, EvidenceKind::ToolConfigParse(_)))
        );
    }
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
fn explicit_parsing_preserves_a_pending_default_configuration() {
    let response = check(
        "CURL_HOME=/workspace/settings curl -K explicit.rc https://example.test",
        Files::default()
            .file("/workspace/explicit.rc", "no-insecure\n")
            .file("/workspace/settings/.curlrc", ""),
    );
    assert_eq!(response.decision, Decision::NeedApproval, "{response:#?}");
    assert!(parse(&response).complete, "{response:#?}");
    assert_eq!(parse(&response).files.len(), 1);
    assert_eq!(parse(&response).files[0].path, "/workspace/explicit.rc");
    assert!(
        response
            .decision_trace
            .execution_semantics
            .iter()
            .any(|s| s.loads_tool_config && s.operation_semantics_unresolved)
    );
}

fn check_rspec(command: &str, files: Files) -> CheckResponse {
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
                .with_environment_observation("SPEC_OPTS", ShellEnvironmentValue::Absent),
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
