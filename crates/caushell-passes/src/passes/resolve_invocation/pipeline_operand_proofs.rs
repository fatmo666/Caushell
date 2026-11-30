//! Transfer native output and argv ownership facts within a single Bash frame.
use caushell_parse::{CommandFact, ParseStatus, ParsedCommandArtifact};
use caushell_profile::{
    EnvironmentValueRef, ProfileRegistry, ResolveInvocationArtifactResult, SessionBindings,
    SessionValue, find_grep_nul_paths, resolve_invocation_artifact_with_bindings,
};
use caushell_types::{RuntimeArgumentDomain, ShellKind};

use super::{InvocationRuntimeContext, runtime_context_for_top_level_command};
use crate::support::{attested_pipeline_tool, stdout_route_is_plain};

struct FindOutput {
    roots: Vec<String>,
    needs_posix_absent: bool,
}

impl FindOutput {
    fn path_domain(&self) -> RuntimeArgumentDomain {
        RuntimeArgumentDomain::PathSet {
            roots: self.roots.clone(),
            may_escape: false,
            basename_suffix: None,
            no_adjacent_slashes: false,
            dot_relative_components: false,
            execdir_leaf: false,
        }
    }
}

fn complete_pipeline(parsed: &ParsedCommandArtifact) -> bool {
    parsed.shell_kind == ShellKind::Bash
        && parsed.status == ParseStatus::Complete
        && parsed.diagnostics.is_empty()
        && parsed.redirections.is_empty()
        && parsed.assignment_commands.is_empty()
        && parsed.declaration_commands.is_empty()
        && parsed.function_definitions.is_empty()
}

fn find_output(
    registry: &ProfileRegistry,
    parsed: &ParsedCommandArtifact,
    bindings: &SessionBindings,
) -> Option<FindOutput> {
    let producer = parsed.commands.first()?;
    let aliases = bindings.alias_bindings().map(|a| (a.name.clone(), a.clone())).collect();
    if !attested_pipeline_tool(
        registry, producer, bindings, &aliases, "find", "gnu_findutils_4_9_0",
    ) || bindings.native_variant("grep") != Some("gnu_grep_3_8_c_locales")
        || !stdout_route_is_plain(parsed, 0)
    {
        return None;
    }
    let ResolveInvocationArtifactResult::Resolved(find) = resolve_invocation_artifact_with_bindings(
        registry, producer, runtime_context_for_top_level_command(parsed, 0, producer), bindings,
    ) else {
        return None;
    };
    let (roots, needs_posix_absent) = find_grep_nul_paths(&find, registry.lookup("grep").profile?)?;
    Some(FindOutput { roots, needs_posix_absent })
}

#[derive(Default)]
pub(super) struct XargsOperands {
    pub domain: Option<RuntimeArgumentDomain>,
    pub leading_options: bool,
}

pub(super) fn xargs_operands(
    registry: &ProfileRegistry,
    parsed: &ParsedCommandArtifact,
    bindings: &SessionBindings,
) -> Option<XargsOperands> {
    let [producer, consumer] = parsed.commands.as_slice() else { return None };
    if !complete_pipeline(parsed)
        || parsed.raw_command.get(..producer.span.start_byte)?.trim() != ""
        || parsed.raw_command.get(producer.span.end_byte..consumer.span.start_byte)?.trim() != "|"
        || parsed.raw_command.get(consumer.span.end_byte..)?.trim() != ""
    {
        return None;
    }
    let aliases = bindings.alias_bindings().map(|a| (a.name.clone(), a.clone())).collect();
    if !attested_pipeline_tool(
        registry, consumer, bindings, &aliases, "xargs", "gnu_findutils_4_9_0",
    ) || bindings.native_variant("sed") != Some("gnu_sed_4_9")
        || !registry.lookup("sed").profile.is_some_and(|profile| {
            profile.trust.source == caushell_profile::ProfileSourceKind::BuiltIn
        })
    {
        return None;
    }
    let [null, command, script] = consumer.tokens.as_slice() else { return None };
    if !matches!(literal(null).as_deref(), Some("-0" | "--null"))
        || literal(command).as_deref() != Some("sed")
        || !literal(script).is_some_and(|word| !word.is_empty() && !word.starts_with('-'))
    {
        return None;
    }
    let output = find_output(registry, parsed, bindings)?;
    let posix_absent = bindings.environment_value("POSIXLY_CORRECT") == EnvironmentValueRef::Absent;
    // Both launchers inherit the sole outer pipeline's environment. Neither
    // command overrides it and the -exec/xargs forms dispatch directly.
    // With POSIXLY_CORRECT absent, every field is an absolute path. With it
    // present, sed's option parser stops at its fixed script.
    Some(XargsOperands {
        domain: (!output.needs_posix_absent || posix_absent).then(|| output.path_domain()),
        leading_options: output.needs_posix_absent && !posix_absent,
    })
}

pub(super) fn read_loop_operands(
    registry: &ProfileRegistry,
    parsed: &ParsedCommandArtifact,
    body_command: &CommandFact,
    entry_bindings: &SessionBindings,
    body_bindings: &mut SessionBindings,
) {
    if let Some((name, domain)) = loop_variable(registry, parsed, body_command, entry_bindings) {
        body_bindings.insert_argument_domain(&name, domain);
    }
}

fn loop_variable(
    registry: &ProfileRegistry,
    parsed: &ParsedCommandArtifact,
    body_command: &CommandFact,
    bindings: &SessionBindings,
) -> Option<(String, RuntimeArgumentDomain)> {
    let [producer, read, body] = parsed.commands.as_slice() else { return None };
    if body != body_command || !complete_pipeline(parsed) || body.command_name.as_deref() != Some("sed") {
        return None;
    }
    if caushell_parse::single_read_loop_pipeline(&parsed.raw_command)?
        != [producer.span.clone(), read.span.clone(), body.span.clone()]
    {
        return None;
    }
    let aliases = bindings.alias_bindings().map(|a| (a.name.clone(), a.clone())).collect();
    if !attested_pipeline_tool(registry, body, bindings, &aliases, "sed", "gnu_sed_4_9")
        || read.command_name.as_deref() != Some("read")
        || read.command_name_runtime_data
        || aliases.contains_key("read")
        || bindings.profile_has_alias_shadow("read")
        || bindings.function_binding("read").is_some()
        || !registry.lookup("read").profile.is_some_and(|profile| {
            profile.trust.source == caushell_profile::ProfileSourceKind::BuiltIn
        })
    {
        return None;
    }
    let [ifs] = read.prefix_assignments.as_slice() else { return None };
    if ifs.name != "IFS" || ifs.operator != caushell_parse::AssignmentOperator::Assign
        || !ifs.value.text.is_empty()
    {
        return None;
    }
    let args = read.tokens.iter().map(literal).collect::<Option<Vec<_>>>()?;
    let [raw, flag, delimiter, name] = args.as_slice() else { return None };
    if raw != "-r" || flag != "-d" || !(delimiter.is_empty() || delimiter.starts_with('\0'))
        || !name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || bindings.runtime_variable_target_is_unresolved(name)
        || bindings.variable_facts(name).integer_scalar
        || bindings.variable_facts(name).array_kind.is_some()
        || bindings.get(name).is_some_and(|value| !matches!(value.value, SessionValue::ExactScalar(_)))
    {
        return None;
    }
    use caushell_types::ShellReferenceTarget;
    let target = ShellReferenceTarget::Variable { name: name.clone() };
    if caushell_profile::shell_write_target(bindings, target.clone()).ok()? != target {
        return None;
    }
    let resolved = resolve_invocation_artifact_with_bindings(
        registry, read, InvocationRuntimeContext::new(), bindings,
    );
    let ResolveInvocationArtifactResult::Resolved(read) = resolved else { return None };
    let writes = caushell_profile::runtime_variable_writes(&read.bound);
    if read.bound.operation_semantics_unresolved || !read.bound.residuals.is_empty()
        || read.bound.form_id.as_str() != "bind_from_stdin" || writes.unresolved
        || !writes.names.iter().map(String::as_str).eq([name.as_str()])
    {
        return None;
    }
    let [script, file] = body.tokens.as_slice() else { return None };
    if !literal(script).is_some_and(|word| !word.is_empty() && !word.starts_with('-'))
        || !file.quoted || !matches!(
        caushell_parse::scalar_argument_parts(&file.text, true, &file.node_kind).as_deref(),
        Some([caushell_parse::ScalarArgumentPart::Parameter(parameter)]) if matches!(
            caushell_profile::exact_shell_parameter_reference(parameter),
            Some(caushell_profile::ShellParameterReference::Variable(variable)) if variable == *name
        )
    ) {
        return None;
    }
    let output = find_output(registry, parsed, bindings)?;
    if output.needs_posix_absent || bindings.shell_state_uncertainty().is_some() {
        return None;
    }
    Some((name.clone(), output.path_domain()))
}

fn literal(token: &caushell_parse::CommandToken) -> Option<String> {
    if token.runtime_data || token.implicit_input_source.is_some() {
        return None;
    }
    caushell_parse::decode_static_shell_argument(&token.text, token.quoted, &token.node_kind)
}
