use caushell_runner::{
    PendingMutation, RunnerContext, SessionTransformPass, SessionView, request_anchor_node_id,
};

use crate::support::{collect_top_level_units, command_unit_indices};

pub struct ProjectTopLevelCommandsPass;

impl SessionTransformPass for ProjectTopLevelCommandsPass {
    fn name(&self) -> &'static str {
        "project_top_level_commands"
    }

    fn run(&self, _session: SessionView<'_>, ctx: &mut RunnerContext) {
        let request = ctx.request().clone();

        ctx.stage_mutation(PendingMutation::AddRequestAnchor {
            node_id: request_anchor_node_id(&request),
            session_id: request.session_id.clone(),
            sequence_no: request.sequence_no,
            raw_text: request.command.clone(),
            cwd_before: request.shell_state_before.cwd.clone(),
            shell_kind: request.shell_kind,
        });

        let Some(parsed) = ctx.parsed_command() else {
            return;
        };

        let mut mutations = Vec::new();

        let units = collect_top_level_units(parsed);
        let indices = command_unit_indices(parsed, &units);
        for unit in units {
            mutations.push(PendingMutation::AddTopLevelCommandInvocation {
                node_id: unit.node_id(&request),
                session_id: request.session_id.clone(),
                sequence_no: request.sequence_no,
                command_index: unit.unit_index,
                raw_text: unit.raw_text(parsed),
                cwd_before: request.shell_state_before.cwd.clone(),
                shell_kind: request.shell_kind,
            });
        }

        ctx.set_command_unit_indices(indices);
        for mutation in mutations {
            ctx.stage_mutation(mutation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProjectTopLevelCommandsPass;
    use crate::ParseCommandPass;
    use caushell_graph::{NodeId, SessionGraph};
    use caushell_runner::{PassRunner, PendingMutation, RunnerContext, SessionView};
    use caushell_types::{
        CheckRequest, CommandSequenceNo, RuntimeMetadata, SessionId, SessionSummary, ShellKind,
    };

    fn sample_request(command: &str) -> CheckRequest {
        CheckRequest {
            session_id: SessionId::new("sess-1"),
            sequence_no: CommandSequenceNo::new(2),
            command: command.to_string(),
            shell_state_before: caushell_types::ShellStateSnapshot::new("/tmp/project".to_string()),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "codex".to_string(),
                tool_name: Some("Bash".to_string()),
                shell_runtime_capabilities:
                    caushell_types::ShellRuntimeCapabilities::persistent_shell(),
            },
            home: Some("/home/alice".to_string()),
            workspace_root: Some("/tmp/project".to_string()),
        }
    }

    fn run_pass(command: &str) -> RunnerContext {
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);

        let graph = SessionGraph::new();
        let summary = SessionSummary::default();
        let mut ctx = RunnerContext::new(sample_request(command));

        runner.run(SessionView::new(&graph, &summary), &mut ctx);
        ctx
    }

    #[test]
    fn projected_indices_follow_the_first_matching_unit_and_reset_on_reparse() {
        for command in [
            "v=1; echo a | cat | wc -l; echo b",
            "unset v; > log; printf x; f() { echo y; }; f",
            "for i in a b; do echo x; echo y; done; echo z",
        ] {
            let mut ctx = run_pass(command);
            let parsed = ctx.parsed_command().unwrap();
            let indices = ctx.command_unit_indices().unwrap();
            assert_eq!(indices.len(), parsed.commands.len());
            for (index, &unit) in indices.iter().enumerate() {
                let expected = crate::support::top_level_unit_for_command(parsed, index)
                    .map(|unit| unit.unit_index)
                    .unwrap_or(index);
                assert_eq!(unit, expected, "{command} at command {index}");
            }
            ctx.set_parsed_command(caushell_parse::parse_command("pwd", ShellKind::Bash).unwrap());
            assert!(ctx.command_unit_indices().is_none());
        }
    }

    #[test]
    fn project_top_level_commands_projects_bare_redirection_as_execution_unit() {
        let ctx = run_pass("> /dev/sda");

        assert!(
            ctx.pending_mutations()
                .contains(&PendingMutation::AddTopLevelCommandInvocation {
                    node_id: NodeId::new("command:sess-1:2:0"),
                    session_id: SessionId::new("sess-1"),
                    sequence_no: CommandSequenceNo::new(2),
                    command_index: 0,
                    raw_text: "> /dev/sda".to_string(),
                    cwd_before: "/tmp/project".to_string(),
                    shell_kind: ShellKind::Bash,
                })
        );
    }
}
