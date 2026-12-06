//! Static judgments for pip forms with unresolved runtime configuration.
#[path = "common/frame_fixture.rs"]
mod frame_fixture;

use caushell_core::ShellQueryCore;
use caushell_types::*;

fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("pip-configuration"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace"),
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}

#[test]
fn pip_unknown_configuration_retains_approval() {
    for command in [
        "pip --disable-pip-version-check list",
        "pip list --disable-pip-version-check",
        "pip show package",
        "pip config list",
        "pip config get global.timeout",
        "pip config set global.timeout 15",
        "pip check --log /outside/report",
    ] {
        let variants = [("pip".into(), "pypa_pip_25_3_linux".into())].into();
        let result = frame_fixture::judge(&mut ShellQueryCore::new(), request(command), variants);
        assert_eq!(result.decision, Decision::NeedApproval, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn pip_version_query_uses_the_information_form() {
    let result = ShellQueryCore::new().check(request("pip --version"));
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
}
