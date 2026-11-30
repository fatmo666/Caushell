use caushell_parse::ParsedCommandArtifact;
use caushell_profile::{ExecutionEnvironment, SessionBindings};
use caushell_runner::ParsedCommandRef;

/// Resolve the command by its execution record before exposing its environment.
pub(crate) fn execution_environment<'a>(
    before: &'a SessionBindings,
    parsed: &'a ParsedCommandArtifact,
    command_ref: &ParsedCommandRef,
) -> ExecutionEnvironment<'a> {
    let command = parsed
        .commands
        .get(command_ref.command_index)
        .filter(|command| command.span == command_ref.span)
        .or_else(|| parsed.commands.iter().find(|command| command.span == command_ref.span));
    command.map_or_else(
        || ExecutionEnvironment::unresolved(before),
        |command| ExecutionEnvironment::for_command(before, command),
    )
}
