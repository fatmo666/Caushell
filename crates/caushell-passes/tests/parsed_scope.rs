use std::sync::Arc;

use caushell_graph::SessionGraph;
use caushell_passes::{ParseCommandPass, ProjectTopLevelCommandsPass, ResolveInvocationPass};
use caushell_profile::ProfileRegistry;
use caushell_runner::{ExecutionUnitOriginKind, PassRunner, RunnerContext, SessionView};
use caushell_types::*;

fn resolve(command: &str) -> RunnerContext {
    let mut ctx = RunnerContext::new(CheckRequest {
        session_id: SessionId::new("parsed-scope"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace")
            .with_variable_knowledge(ShellStateKnowledge::ExportedOnly)
            .with_exact_scalar_variable("IFS", " \t\n", false),
        workspace_root: Some("/workspace".into()),
        home: None,
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: None,
            shell_runtime_capabilities: ShellRuntimeCapabilities::cwd_persistent(),
        },
    });
    let mut runner = PassRunner::new();
    runner.register_request_transform_pass(ParseCommandPass);
    runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
    runner.register_session_transform_pass(ResolveInvocationPass::new(
        ProfileRegistry::built_in().unwrap(),
    ));
    runner.run(
        SessionView::new(&SessionGraph::new(), &SessionSummary::default()),
        &mut ctx,
    );
    ctx
}

#[test]
fn read_only_units_share_the_request_parse() {
    let ctx = resolve("echo hello; pwd && printf done");
    let parsed = ctx.shared_parsed_command().unwrap();
    let units = ctx.execution_unit_resolve_records();
    assert_eq!(units.len(), 3);
    assert!(
        units
            .iter()
            .all(|unit| Arc::ptr_eq(&unit.parsed_scope, &parsed))
    );
}

#[test]
fn redirect_projection_is_local_to_its_own_command() {
    let ctx = resolve(r#"for p in a/x b/y; do echo hi > out_$(basename "$p"); pwd; done"#);
    let parsed = ctx.shared_parsed_command().unwrap();
    let unit = |name: &str| {
        ctx.execution_unit_resolve_records()
            .iter()
            .find(|r| {
                r.origin_kind == ExecutionUnitOriginKind::TopLevel
                    && r.rendered_command_text.starts_with(name)
            })
            .unwrap()
    };
    let owner = &unit("echo").parsed_scope;
    assert!(
        owner.redirections[0]
            .target
            .as_ref()
            .unwrap()
            .runtime_argument_domain
            .is_some()
    );
    assert!(
        parsed.redirections[0]
            .target
            .as_ref()
            .unwrap()
            .runtime_argument_domain
            .is_none()
    );
    assert!(Arc::ptr_eq(&unit("pwd").parsed_scope, &parsed));
}
