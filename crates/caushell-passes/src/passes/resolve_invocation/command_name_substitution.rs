use caushell_parse::{CommandFact, CommandSubstitutionFact, parse_command_substitutions};
use caushell_types::ShellKind;

pub(super) fn substitutions(
    command: &CommandFact,
    shell: ShellKind,
) -> Vec<CommandSubstitutionFact> {
    let Some(word) = command.command_name.as_deref().filter(|word| {
        !command.command_name_runtime_data && (word.contains("$(") || word.contains('`'))
    }) else {
        return Vec::new();
    };
    let Ok(mut facts) = parse_command_substitutions(word, shell) else {
        return Vec::new();
    };
    // The expansion frontier visits each child's own words. Only immediate
    // substitutions belong to the executable word at this boundary.
    let mut previous_end = 0;
    facts.retain(|fact| {
        if fact.span.start_byte < previous_end {
            return false;
        }
        previous_end = fact.span.end_byte;
        true
    });
    facts
}
