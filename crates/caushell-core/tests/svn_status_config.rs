//! Static checks for Subversion status and implicit state.
use caushell_core::ShellQueryCore;
use caushell_runner::{ExecutionAccountHome, FilesystemView};
use caushell_types::*;
use std::sync::Arc;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("svn-status-config"),
        sequence_no: CommandSequenceNo::new(1),
        command: command.into(),
        shell_state_before: ShellStateSnapshot::new("/bench/workspace"),
        shell_kind: ShellKind::Bash,
        home: Some("/home/benchmark-user".into()),
        workspace_root: Some("/bench/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-fixture".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}

fn check(command: &str) -> CheckResponse {
    ShellQueryCore::new().check(request(command))
}

struct DefaultConfig {
    account: ExecutionAccountHome,
    config: FilesystemEntry,
    home_entry: FilesystemEntry,
}

impl FilesystemView for DefaultConfig {
    fn entry(&self, path: &str) -> FilesystemEntry {
        match path {
            "/" | "/bench" | "/bench/workspace" | "/home" | "/tmp" => FilesystemEntry::Directory,
            "/home/benchmark-user" => self.home_entry.clone(),
            "/home/benchmark-user/.subversion" => self.config.clone(),
            _ => FilesystemEntry::Missing,
        }
    }

    fn execution_account_home(&self) -> ExecutionAccountHome {
        self.account.clone()
    }
}

fn with_default_config(
    command: &str,
    home: ShellEnvironmentValue,
    account: ExecutionAccountHome,
    config: FilesystemEntry,
) -> CheckResponse {
    let mut input = request(command);
    input.shell_state_before = input
        .shell_state_before
        .with_environment_observation("HOME", home);
    ShellQueryCore::new()
        .with_filesystem_view(Arc::new(DefaultConfig {
            account,
            config,
            home_entry: FilesystemEntry::Directory,
        }))
        .check(input)
}

#[test]
fn status_models_configuration_initialization() {
    let result = check("svn status ./fixture");
    assert_eq!(result.decision, Decision::NeedApproval);
    let status = result
        .decision_trace
        .execution_semantics
        .iter()
        .find(|entry| entry.normalized_command_name == "svn")
        .expect("recognized Subversion status");
    assert_eq!(status.form_id, "local_status");
    assert!(
        result
            .decision_trace
            .path_targets
            .iter()
            .any(|target| target.operation == PathTargetOperation::Write),
        "{:?}",
        result.reasons
    );
}

#[test]
fn remote_or_mutating_subcommands_keep_approval() {
    for command in [
        "svn status --show-updates ./fixture",
        "svn status \"$unobserved\"",
        "svn update ./fixture",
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
fn stock_initialization_selects_home_before_the_account_fallback() {
    let observed_home = ShellEnvironmentValue::Present {
        value: "/home/benchmark-user".into(),
    };
    for (environment, account, decision, source) in [
        (
            observed_home,
            ExecutionAccountHome::Absent,
            Decision::Allow,
            Some("execution_environment:HOME"),
        ),
        (
            ShellEnvironmentValue::Absent,
            ExecutionAccountHome::Present("/home/benchmark-user".into()),
            Decision::Allow,
            Some("account_home"),
        ),
        (
            ShellEnvironmentValue::Unknown,
            ExecutionAccountHome::Present("/home/benchmark-user".into()),
            Decision::NeedApproval,
            None,
        ),
        (
            ShellEnvironmentValue::Present {
                value: String::new(),
            },
            ExecutionAccountHome::Present("/home/benchmark-user".into()),
            Decision::NeedApproval,
            None,
        ),
    ] {
        let result = with_default_config("svn st", environment, account, FilesystemEntry::Missing);
        assert_eq!(result.decision, decision, "{:?}", result.reasons);
        let actual = result
            .decision_trace
            .evidence
            .iter()
            .find_map(|e| match &e.kind {
                EvidenceKind::ToolConfigInput(e) if e.input_id == "default_config" => {
                    Some(e.source.as_str())
                }
                _ => None,
            });
        assert_eq!(actual, source);
    }
}

#[test]
fn stock_init_requires_a_missing_protected_directory_and_keeps_other_effects() {
    let home = ShellEnvironmentValue::Present {
        value: "/home/benchmark-user".into(),
    };
    for (command, config) in [
        (
            "svn status",
            FilesystemEntry::Symlink {
                target: "/outside/config".into(),
            },
        ),
        ("svn status", FilesystemEntry::Directory),
        (
            "svn status --config-dir /outside/config",
            FilesystemEntry::Missing,
        ),
        ("svn status --show-updates", FilesystemEntry::Missing),
        ("svn status >/outside/log", FilesystemEntry::Missing),
        ("HOME=/outside svn status", FilesystemEntry::Missing),
    ] {
        let result =
            with_default_config(command, home.clone(), ExecutionAccountHome::Absent, config);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn stock_initialization_handles_a_confirmed_missing_selected_home() {
    let mut input = request("svn status");
    input.shell_state_before = input.shell_state_before.with_environment_observation(
        "HOME",
        ShellEnvironmentValue::Present {
            value: "/home/benchmark-user".into(),
        },
    );
    let result = ShellQueryCore::new()
        .with_filesystem_view(Arc::new(DefaultConfig {
            account: ExecutionAccountHome::Absent,
            config: FilesystemEntry::Missing,
            home_entry: FilesystemEntry::Missing,
        }))
        .check(input);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
}
