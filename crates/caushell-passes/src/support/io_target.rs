use std::collections::BTreeMap;

use caushell_parse::{CommandFact, ParseStatus, ParsedCommandArtifact, PipelinePosition};
use caushell_profile::{
    BindError, BoundInvocation, EffectKind, EffectTarget, PathAccessKind,
    ResolveInvocationArtifactResult, collect_dispatch_command_projection,
};
use caushell_query::{IoTarget, IoTargetQuery};
use caushell_runner::{ExecutionUnitOriginKind, PathOperation, PendingMutation, RunnerContext};
use caushell_types::{FilesystemEntry, PathResolution, RuleId, SemanticResolution};

use super::{ExecutionResolveRecordRef, redirection_parent_command_index};
use crate::path::{derived_path_slot_name, path_operand_depends_on_cwd, resolve_path_operand};

pub(crate) fn bound_invocation(
    result: &ResolveInvocationArtifactResult,
) -> Option<&BoundInvocation> {
    match result {
        ResolveInvocationArtifactResult::Resolved(resolved) => Some(&resolved.bound),
        ResolveInvocationArtifactResult::SelectionError {
            partial_bound: Some(bound),
            ..
        } => Some(bound),
        _ => None,
    }
}

/// An effect must explicitly describe content opening. A namespace effect on
/// the same slot cannot be erased by another annotated effect.
pub(crate) fn slot_uses_content_open(
    bound: &BoundInvocation,
    slot: &str,
    kind: EffectKind,
) -> bool {
    let mut found = false;
    for (index, effect) in bound.effects.iter().enumerate() {
        let matches_slot = match &effect.target {
            EffectTarget::Slot(name) => name.as_str() == slot,
            EffectTarget::DerivedPath(_) => derived_path_slot_name(index) == slot,
            _ => false,
        };
        if effect.kind != kind || !matches_slot {
            continue;
        }
        if effect.path_access != Some(PathAccessKind::ContentOpen) {
            return false;
        }
        found = true;
    }
    found
}

/// Build a sparse syntax-only FD snapshot only for a stream-alias candidate.
/// Redirection operands are opened before their own FD update; tool operands
/// are opened after all redirections. Never replay across shell actions.
pub(crate) fn content_io_target(
    parsed: &ParsedCommandArtifact,
    command_index: Option<usize>,
    before_redirection: Option<usize>,
    resolution: &PathResolution,
    cwd_dependent: bool,
    shell_cwd: &str,
    home: Option<&str>,
    bindings: Option<&caushell_profile::SessionBindings>,
) -> IoTarget {
    content_io_target_with_entry(
        parsed,
        command_index,
        before_redirection,
        resolution,
        cwd_dependent,
        shell_cwd,
        home,
        bindings,
        &BTreeMap::new(),
    )
}

pub(super) fn content_io_target_with_entry(
    parsed: &ParsedCommandArtifact,
    command_index: Option<usize>,
    before_redirection: Option<usize>,
    resolution: &PathResolution,
    cwd_dependent: bool,
    shell_cwd: &str,
    home: Option<&str>,
    bindings: Option<&caushell_profile::SessionBindings>,
    inherited: &BTreeMap<String, IoTarget>,
) -> IoTarget {
    let Some(path) = resolution.concrete_path() else {
        return IoTarget::Path {
            resolution: resolution.clone(),
            cwd_dependent,
        };
    };
    if path == "/dev/null" {
        return IoTarget::Discard;
    }
    if IoTargetQuery::descriptor_alias(path).is_none() {
        return IoTarget::Path {
            resolution: resolution.clone(),
            cwd_dependent,
        };
    }
    let snapshot = replay_descriptors(
        parsed,
        command_index,
        before_redirection,
        shell_cwd,
        home,
        bindings,
        inherited,
        |_, target| target,
    );
    IoTargetQuery::content_path(resolution, cwd_dependent, &snapshot)
}

fn replay_descriptors(
    parsed: &ParsedCommandArtifact,
    command_index: Option<usize>,
    before_redirection: Option<usize>,
    shell_cwd: &str,
    home: Option<&str>,
    bindings: Option<&caushell_profile::SessionBindings>,
    inherited: &BTreeMap<String, IoTarget>,
    mut classify_open: impl FnMut(usize, IoTarget) -> IoTarget,
) -> BTreeMap<String, IoTarget> {
    let mut snapshot = inherited.clone();
    for (index, redirection) in parsed.redirections.iter().enumerate() {
        if before_redirection.is_some_and(|stop| index >= stop) {
            break;
        }
        if redirection_parent_command_index(parsed, redirection) != command_index {
            continue;
        }
        // Unowned bare redirects belong to separate top-level actions.
        if command_index.is_none()
            && before_redirection.is_some_and(|stop| {
                redirection.top_level_span != parsed.redirections[stop].top_level_span
            })
        {
            continue;
        }
        let operator = redirection.operator.as_deref().unwrap_or_default();
        let descriptor = match redirection.file_descriptor.as_deref() {
            Some(text) => match IoTargetQuery::canonical_descriptor(text) {
                Some(fd) => fd,
                None => {
                    // A dynamic destination could replace any previously known FD.
                    for target in snapshot.values_mut() {
                        *target = IoTarget::UnknownDescriptor {
                            descriptor: text.into(),
                        };
                    }
                    for fd in ["0", "1", "2"] {
                        snapshot.insert(
                            fd.into(),
                            IoTarget::UnknownDescriptor {
                                descriptor: text.into(),
                            },
                        );
                    }
                    continue;
                }
            },
            None if operator.starts_with('<') => "0",
            None if operator.starts_with('>') || operator.starts_with('&') => "1",
            _ => continue,
        };
        let mut moved = None;
        let target = match operator {
            "<&-" | ">&-" => IoTarget::Closed,
            "<&" | ">&" => match redirection.target.as_ref().map(|token| token.text.as_str()) {
                Some("-") => IoTarget::Closed,
                Some(text) => {
                    let source = text.strip_suffix('-').unwrap_or(text);
                    if source.len() != text.len() {
                        moved = IoTargetQuery::canonical_descriptor(source);
                    }
                    IoTargetQuery::descriptor(source, &snapshot)
                }
                None => IoTarget::UnknownDescriptor {
                    descriptor: descriptor.into(),
                },
            },
            "<<" | "<<-" | "<<<" => IoTarget::InlineContent {
                redirection_index: index,
            },
            "<" | "<>" | ">" | ">>" | ">|" | "&>" | "&>>" => {
                if redirection
                    .target
                    .as_ref()
                    .is_some_and(|token| token.node_kind == "process_substitution")
                {
                    let target = IoTarget::ProcessSubstitution {
                        redirection_index: index,
                    };
                    snapshot.insert(descriptor.into(), target.clone());
                    if matches!(operator, "&>" | "&>>") {
                        snapshot.insert("2".into(), target);
                    }
                    continue;
                }
                let (resolution, dependent) = redirection.target.as_ref().map_or_else(
                    || {
                        (
                            PathResolution::UnsupportedDynamicText {
                                text: "missing redirection target".into(),
                            },
                            true,
                        )
                    },
                    |token| {
                        (
                            resolve_path_operand(
                                &token.text,
                                token.quoted,
                                &token.node_kind,
                                shell_cwd,
                                home,
                            )
                            .map(|path| PathResolution::Concrete { path })
                            .unwrap_or_else(|| {
                                PathResolution::UnsupportedDynamicText {
                                    text: token.text.clone(),
                                }
                            }),
                            path_operand_depends_on_cwd(
                                &token.text,
                                token.quoted,
                                &token.node_kind,
                                None,
                            ),
                        )
                    },
                );
                let target = network_redirect_target(parsed, index, bindings, shell_cwd, home)
                    .unwrap_or_else(|| {
                        IoTargetQuery::content_path(&resolution, dependent, &snapshot)
                    });
                classify_open(index, target)
            }
            _ => continue,
        };
        if matches!(operator, "&>" | "&>>") {
            snapshot.insert("2".into(), target.clone());
        }
        snapshot.insert(descriptor.into(), target);
        if let Some(source) = moved.filter(|source| *source != descriptor) {
            snapshot.insert(source.into(), IoTarget::Closed);
        }
    }
    // Bash applies |&'s implicit stderr duplication after explicit redirections.
    // Tool operands see it; redirection operands evaluated earlier do not.
    if before_redirection.is_none()
        && command_index.is_some_and(|index| pipeline_merges_stderr(parsed, index))
    {
        let stdout = IoTargetQuery::descriptor("1", &snapshot);
        snapshot.insert("2".into(), stdout);
    }
    snapshot
}

/// Whether command-local descriptor replay covers the entire redirection
/// scope. An enclosing compound redirect needs separate inheritance proof.
pub(super) fn has_local_descriptor_scope(
    parsed: &ParsedCommandArtifact,
    index: usize,
    command: &CommandFact,
) -> bool {
    let scope = &command.top_level_span;
    parsed.status == ParseStatus::Complete
        && parsed.commands.get(index) == Some(command)
        && !parsed.redirections.iter().any(|redirect| {
            redirect.span.start_byte < scope.end_byte
                && scope.start_byte < redirect.span.end_byte
                && redirect.parent_command_span.is_none()
        })
}

/// Bash installs the pipe before applying the stage's explicit redirects.
pub(super) fn has_stdout_pipeline(command: &CommandFact) -> bool {
    let scope = &command.top_level_span;
    matches!(
        command.pipeline_position,
        Some(PipelinePosition::First | PipelinePosition::Middle)
    ) && command.pipeline_span.as_ref().is_some_and(|pipeline| {
        scope.start_byte <= pipeline.start_byte && pipeline.end_byte <= scope.end_byte
    })
}

/// Prove that fd 1 ends at a pipe or a writable ordinary file using the
/// same descriptor replay and namespace facts as the redirection guards.
pub(crate) fn stdout_is_proven_nonterminal(
    ctx: &RunnerContext,
    record: ExecutionResolveRecordRef<'_>,
) -> bool {
    let Some(command) = record.command() else {
        return false;
    };
    let index = record.command_index();
    let parsed = record.parsed_scope();
    if record.variable_frame().is_some() || !has_local_descriptor_scope(parsed, index, command) {
        return false;
    }
    let mut entry = BTreeMap::new();
    if ctx.request().shell_state_before.stdout_is_terminal == Some(false)
        && (index == 0 || inherits_request_stdout(ctx, index))
    {
        entry.insert("1".into(), IoTarget::Pipeline);
    }
    if has_stdout_pipeline(command) {
        let mut start = command.span.start_byte;
        let mut end = command.span.end_byte;
        for redirect in parsed
            .redirections
            .iter()
            .filter(|redirect| redirection_parent_command_index(parsed, redirect) == Some(index))
        {
            start = start.min(redirect.span.start_byte);
            end = end.max(redirect.span.end_byte);
        }
        // A compound stage can rebind stdout before reaching this command.
        // Only a directly connected simple stage inherits the initial pipe.
        if command
            .shell_scope_span
            .as_ref()
            .is_some_and(|scope| scope.start_byte == start && scope.end_byte == end)
        {
            entry.insert("1".into(), IoTarget::Pipeline);
        }
    }
    let fallback = ctx.request().shell_state_before.cwd();
    let cases = record.entry_cwd_cases(fallback);
    !cases.is_empty()
        && cases.into_iter().all(|case| {
            let snapshot = replay_descriptors(
                parsed,
                Some(index),
                None,
                case.resolution_base(fallback),
                ctx.request().home.as_deref(),
                Some(record.bindings()),
                &entry,
                |redirect_index, target| match &target {
                    IoTarget::Path {
                        resolution,
                        cwd_dependent,
                    } if (!cwd_dependent
                        || matches!(case, caushell_runner::CwdPathContext::Exact(_)))
                        && regular_write_redirect(ctx, record, redirect_index, resolution) =>
                    {
                        target
                    }
                    // Path aliases require proof about how the shell opens them.
                    // A descriptor duplication still retains its proven target.
                    _ => IoTarget::UnknownDescriptor {
                        descriptor: "path open".into(),
                    },
                },
            );
            matches!(
                IoTargetQuery::descriptor("1", &snapshot),
                IoTarget::Pipeline | IoTarget::Path { .. }
            )
        })
}

fn inherits_request_stdout(ctx: &RunnerContext, index: usize) -> bool {
    let Some(parsed) = ctx.parsed_command() else {
        return false;
    };
    let Some(command) = parsed.commands.get(index) else {
        return false;
    };
    // A later source position in a loop can precede the command on its next iteration.
    if command.control_flow_span.is_some() {
        return false;
    }

    let can_share_stdout = |prior: &CommandFact| {
        let in_finished_subshell = prior
            .subshell_span
            .as_ref()
            .is_some_and(|scope| command.span.start_byte >= scope.end_byte);
        let in_finished_pipeline_stage = matches!(
            prior.pipeline_position,
            Some(PipelinePosition::First | PipelinePosition::Middle)
        ) && prior
            .pipeline_span
            .as_ref()
            .is_some_and(|pipeline| command.span.start_byte >= pipeline.end_byte);
        !in_finished_subshell && !in_finished_pipeline_stage
    };
    let expected = parsed.commands[..index]
        .iter()
        .filter(|prior| can_share_stdout(prior))
        .count();
    // A function call can supply only records for its body. Require a known
    // invocation for each preceding command that could affect this shell.
    ctx.execution_unit_resolve_records()
        .iter()
        .filter(|prior| {
            let index_before = prior.command_ref.command_index;
            prior.origin_kind == ExecutionUnitOriginKind::TopLevel
                && index_before < index
                && can_share_stdout(&parsed.commands[index_before])
        })
        .try_fold(0, |seen, prior| {
            let name = match &prior.result {
                ResolveInvocationArtifactResult::Resolved(resolved) => {
                    if resolved.normalized_command_name == "command" {
                        let dispatch = collect_dispatch_command_projection(&resolved.bound);
                        return (!resolved.bound.operation_semantics_unresolved
                            && dispatch.unresolved.is_empty()
                            && dispatch.resolved.iter().all(|child| {
                                !may_change_shell_stdout(&child.command.text)
                                    && child.command.text != "command"
                            }))
                        .then_some(seen + 1);
                    }
                    &resolved.normalized_command_name
                }
                ResolveInvocationArtifactResult::SelectionError {
                    error: BindError::UnresolvedAliasExpansion { .. },
                    ..
                }
                | ResolveInvocationArtifactResult::MissingCommandName { .. } => return None,
                ResolveInvocationArtifactResult::NoProfile {
                    normalized_command_name,
                    ..
                }
                | ResolveInvocationArtifactResult::SelectionError {
                    normalized_command_name,
                    ..
                } => {
                    normalized_command_name
                }
            };
            // Redirections on ordinary commands end with the invocation.
            // Shell code and exec can change the caller's own descriptors.
            (!may_change_shell_stdout(name)
                && name != "command"
                && prior.bindings.retained_function_binding(name).is_none())
            .then_some(seen + 1)
        })
        == Some(expected)
}

fn may_change_shell_stdout(name: &str) -> bool {
    matches!(
        name,
        "exec" | "eval" | "source" | "." | "trap" | "builtin" | "enable" | "mapfile" | "readarray"
    )
}

fn regular_write_redirect(
    ctx: &RunnerContext,
    record: ExecutionResolveRecordRef<'_>,
    redirect_index: usize,
    lexical: &PathResolution,
) -> bool {
    let Some(policy) = ctx.target_path_policy() else {
        return false;
    };
    let Some(lexical) = lexical.concrete_path() else {
        return false;
    };
    let effect_key = format!("redirect:{redirect_index}");
    let mut facts = ctx
        .pending_mutations()
        .iter()
        .filter_map(|mutation| match mutation {
            PendingMutation::AddPathTargetFact { fact, .. }
                if fact.source_node_id == record.source_node_id().0
                    && fact.effect_key == effect_key
                    && fact.lexical.concrete_path() == Some(lexical) =>
            {
                Some(fact)
            }
            _ => None,
        })
        .peekable();
    facts.peek().is_some()
        && facts.all(|fact| {
            let SemanticResolution::Resolved { value } = &fact.resolution else {
                return false;
            };
            let Some(path) = value.concrete_path() else {
                return false;
            };
            if !policy
                .check_target(fact, PathOperation::Write, RuleId::OutsideWorkspaceMutation)
                .is_exempt()
            {
                return false;
            }
            match fact
                .observations
                .iter()
                .find(|observation| observation.path == path)
                .map(|observation| &observation.entry)
            {
                Some(FilesystemEntry::File) => ctx.filesystem_view().is_regular_file(path),
                Some(FilesystemEntry::Missing) => {
                    // A successful write-open creates an ordinary file. The
                    // parent must exist in the resolved execution namespace.
                    std::path::Path::new(path)
                        .parent()
                        .and_then(std::path::Path::to_str)
                        .is_some_and(|parent| {
                            fact.observations.iter().any(|observation| {
                                observation.path == parent
                                    && observation.entry == FilesystemEntry::Directory
                            })
                        })
                }
                _ => false,
            }
        })
}

/// Same shared FD query, with concrete inherited shell-frame targets. Local
/// updates always win. No host descriptor scan and no command-specific rule.
pub(crate) fn execution_content_io_target(
    ctx: &caushell_runner::RunnerContext,
    source: &caushell_graph::NodeId,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    before_redirection: Option<usize>,
    resolution: &PathResolution,
    cwd_dependent: bool,
    shell_cwd: &str,
    home: Option<&str>,
) -> IoTarget {
    let bindings = ctx
        .execution_unit_resolve_records()
        .iter()
        .find(|record| &record.source_node_id == source)
        .map(|r| &r.bindings);
    let Some(descriptor) = resolution
        .concrete_path()
        .and_then(IoTargetQuery::descriptor_alias)
    else {
        return content_io_target(
            parsed,
            Some(command_index),
            before_redirection,
            resolution,
            cwd_dependent,
            shell_cwd,
            home,
            bindings,
        );
    };
    // Seed only referenced entry FDs, BEFORE ordered local changes. Resolving
    // an unknown final alias afterwards would confuse an earlier copy with a
    // later source reassignment (0<&3 3<other), losing the real data origin.
    let mut needed = std::collections::BTreeSet::from([descriptor]);
    for (index, redirection) in parsed.redirections.iter().enumerate() {
        if before_redirection.is_some_and(|stop| index >= stop) {
            break;
        }
        if redirection_parent_command_index(parsed, redirection) != Some(command_index) {
            continue;
        }
        let fd = redirection.target.as_ref().and_then(|token| {
            if matches!(redirection.operator.as_deref(), Some("<&" | ">&")) {
                IoTargetQuery::canonical_descriptor(
                    token.text.strip_suffix('-').unwrap_or(&token.text),
                )
            } else {
                IoTargetQuery::descriptor_alias(&token.text)
            }
        });
        if let Some(fd) = fd {
            needed.insert(fd);
        }
    }
    let mut inherited =
        super::shell_redirections::syntax_descriptor_entries(ctx, source, parsed, command_index);
    inherited.extend(
        needed
            .into_iter()
            .filter(|fd| !matches!(*fd, "0" | "1" | "2"))
            .filter_map(|fd| {
                super::shell_io_scope::inherited_shell_descriptor_target(ctx, source, fd)
                    .map(|target| (fd.into(), target))
            })
            .collect::<BTreeMap<_, _>>(),
    );
    content_io_target_with_entry(
        parsed,
        Some(command_index),
        before_redirection,
        resolution,
        cwd_dependent,
        shell_cwd,
        home,
        bindings,
        &inherited,
    )
}

/// A shell redirect opening has native syntax that an ordinary tool content
/// operand does not. FD snapshot queries remain independent of this spelling.
pub(crate) fn redirection_io_target(
    parsed: &ParsedCommandArtifact,
    command_index: Option<usize>,
    index: usize,
    resolution: &PathResolution,
    cwd_dependent: bool,
    cwd: &str,
    home: Option<&str>,
    bindings: Option<&caushell_profile::SessionBindings>,
) -> IoTarget {
    network_redirect_target(parsed, index, bindings, cwd, home).unwrap_or_else(|| {
        content_io_target(
            parsed,
            command_index,
            Some(index),
            resolution,
            cwd_dependent,
            cwd,
            home,
            bindings,
        )
    })
}

pub(crate) fn execution_redirection_io_target(
    ctx: &caushell_runner::RunnerContext,
    source: &caushell_graph::NodeId,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    index: usize,
    resolution: &PathResolution,
    cwd_dependent: bool,
    cwd: &str,
    home: Option<&str>,
) -> IoTarget {
    let bindings = ctx
        .execution_unit_resolve_records()
        .iter()
        .find(|r| &r.source_node_id == source)
        .map(|r| &r.bindings);
    network_redirect_target(parsed, index, bindings, cwd, home).unwrap_or_else(|| {
        execution_content_io_target(
            ctx,
            source,
            parsed,
            command_index,
            Some(index),
            resolution,
            cwd_dependent,
            cwd,
            home,
        )
    })
}

fn network_redirect_target(
    parsed: &ParsedCommandArtifact,
    index: usize,
    bindings: Option<&caushell_profile::SessionBindings>,
    cwd: &str,
    home: Option<&str>,
) -> Option<IoTarget> {
    if parsed.shell_kind != caushell_types::ShellKind::Bash {
        return None;
    }
    let redirect = parsed.redirections.get(index)?;
    if !matches!(
        redirect.operator.as_deref(),
        Some("<" | "<>" | ">" | ">>" | ">|" | "&>" | "&>>")
    ) {
        return None;
    }
    let original = redirect.target.as_ref()?;
    // Literal opens need only quote removal, not a variable/path projection.
    if let Some(value) = caushell_parse::decode_static_shell_argument(
        &original.text,
        original.quoted,
        &original.node_kind,
    ) {
        return IoTargetQuery::bash_network_redirection(&value);
    }
    let fact = crate::path::collect_redirection_path_fact(
        redirect,
        index,
        cwd,
        home,
        bindings,
        parsed.shell_kind,
    )?;
    let token = fact.fact.target.as_ref()?;
    let arg = caushell_profile::ProjectedArg {
        word_context: Default::default(),
        text: token.text.clone(),
        quoted: token.quoted,
        node_kind: token.node_kind.clone(),
        span: token.span.clone(),
        kind: caushell_profile::ProjectedArgKind::Positional,
        implicit_input_source: None,
        runtime_argument_domain: None,
        runtime_data: false,
        substitution_shape: None,
        native_region_field: None,
        lexical_field_prefix: None,
    };
    let shape = caushell_profile::argument_structure(&arg);
    if let Some(value) = shape.exact_value() {
        return IoTargetQuery::bash_network_redirection(value);
    }
    // Mask one opaque scalar expansion only to prove the surrounding native
    // open grammar. The marker is never an address or a materialized value.
    if token.quoted
        && token.node_kind == "string"
        && token.text.len() <= 8192
        && let [substitution] = original.command_substitutions.as_slice()
    {
        let masked = token
            .text
            .replacen(&substitution.text, "UNKNOWN_SOCKET_COMPONENT", 1);
        if caushell_parse::decode_static_shell_argument(&masked, true, "string")
            .is_some_and(|value| IoTargetQuery::bash_network_redirection(&value).is_some())
        {
            return Some(IoTarget::Network { endpoint: None });
        }
    }
    let rest = shape
        .static_prefix
        .strip_prefix("/dev/tcp/")
        .or_else(|| shape.static_prefix.strip_prefix("/dev/udp/"))?;
    // Every possible spelling must match the native socket-open grammar.
    // Unknown host/service bytes never stand in for a proven destination.
    (shape.fields == caushell_profile::ArgumentFieldCount::ExactlyOne
        && (rest.contains('/') || shape.static_suffix.contains('/')))
    .then_some(IoTarget::Network { endpoint: None })
}

fn pipeline_merges_stderr(parsed: &ParsedCommandArtifact, index: usize) -> bool {
    let Some(command) = parsed
        .commands
        .get(index)
        .filter(|command| command.in_pipeline)
    else {
        return false;
    };
    let Some(next) = parsed
        .commands
        .iter()
        .filter(|next| {
            next.in_pipeline
                && next.top_level_span == command.top_level_span
                && next.span.start_byte > command.span.start_byte
        })
        .min_by_key(|next| next.span.start_byte)
    else {
        return false;
    };
    let end = parsed
        .redirections
        .iter()
        .filter(|redirect| redirection_parent_command_index(parsed, redirect) == Some(index))
        .map(|redirect| redirect.span.end_byte)
        .fold(command.span.end_byte, usize::max);
    parsed
        .raw_command
        .get(end..next.span.start_byte)
        .is_some_and(|separator| separator.trim_start().starts_with("|&"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn inherited_sources_are_replayed_before_local_alias_opens_and_rebinding() {
        use caushell_runner::{PassRunner, RunnerContext, SessionView};
        let request = caushell_types::CheckRequest {
            session_id: caushell_types::SessionId::new("io-scope"),
            sequence_no: caushell_types::CommandSequenceNo::new(1),
            command: "sh -c 'cat < /dev/fd/3 3<public.txt' 3<.env | cat".into(),
            shell_state_before: caushell_types::ShellStateSnapshot::new("/tmp/project"),
            shell_kind: caushell_types::ShellKind::Bash,
            home: None,
            workspace_root: Some("/tmp/project".into()),
            runtime: caushell_types::RuntimeMetadata {
                runtime_name: "unit".into(),
                tool_name: None,
                shell_runtime_capabilities:
                    caushell_types::ShellRuntimeCapabilities::persistent_shell(),
            },
        };
        let mut ctx = RunnerContext::new(request);
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(crate::ParseCommandPass);
        runner.register_session_transform_pass(crate::ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(crate::ResolveInvocationPass::new(
            caushell_profile::ProfileRegistry::built_in().unwrap(),
        ));
        runner.run(
            SessionView::new(
                &caushell_graph::SessionGraph::new(),
                &caushell_types::SessionSummary::new(),
            ),
            &mut ctx,
        );
        let child = ctx
            .execution_unit_resolve_records()
            .iter()
            .find(|r| {
                r.origin_kind == caushell_runner::ExecutionUnitOriginKind::ShellCommandStringPayload
            })
            .unwrap();
        let result = super::execution_content_io_target(
            &ctx,
            &child.source_node_id,
            &child.parsed_scope,
            child.command_ref.command_index,
            None,
            &caushell_types::PathResolution::Concrete {
                path: "/dev/stdin".into(),
            },
            false,
            "/tmp/project",
            None,
        );
        assert_eq!(
            result,
            path("/tmp/project/.env", true),
            "{:#?}",
            child.parsed_scope
        );
    }
    use super::*;

    fn query(command: &str, path: &str, before: Option<usize>) -> IoTarget {
        let parsed =
            caushell_parse::parse_command(command, caushell_types::ShellKind::Bash).unwrap();
        content_io_target(
            &parsed,
            Some(0),
            before,
            &PathResolution::Concrete { path: path.into() },
            false,
            "/tmp/project",
            None,
            None,
        )
    }

    fn path(path: &str, dependent: bool) -> IoTarget {
        IoTarget::Path {
            resolution: PathResolution::Concrete { path: path.into() },
            cwd_dependent: dependent,
        }
    }

    #[test]
    fn snapshots_distinguish_operand_open_from_redirection_open() {
        assert_eq!(
            query("tee /dev/stdout > /opt/shared/out", "/dev/stdout", None),
            path("/opt/shared/out", false)
        );
        assert_eq!(
            query(
                "printf DATA > /dev/stdout > /opt/shared/out",
                "/dev/stdout",
                Some(0)
            ),
            IoTarget::InheritedDescriptor {
                descriptor: "1".into()
            }
        );
        assert_eq!(
            query(
                "printf DATA > /opt/shared/out > /dev/stdout",
                "/dev/stdout",
                Some(1)
            ),
            path("/opt/shared/out", false)
        );
    }

    #[test]
    fn socket_opening_does_not_reinterpret_arbitrary_snapshot_path_queries() {
        let command = "printf x >/dev/tcp/127.0.0.1/80";
        assert_eq!(
            query(command, "/dev/stdout", Some(0)),
            IoTarget::InheritedDescriptor {
                descriptor: "1".into()
            }
        );
        assert_eq!(
            query(command, "/dev/stdout", None),
            IoTarget::Network {
                endpoint: Some("127.0.0.1:80".into())
            }
        );
        assert_eq!(
            query(command, "/dev/tcp/127.0.0.1/80", None),
            path("/dev/tcp/127.0.0.1/80", false)
        );
    }

    #[test]
    fn aliases_capture_the_previous_target_not_future_rebinding() {
        assert_eq!(
            query("tee /dev/fd/3 3>&1 > /opt/shared/out", "/dev/fd/3", None),
            IoTarget::InheritedDescriptor {
                descriptor: "1".into()
            }
        );
        assert_eq!(
            query("tee /dev/fd/3 > /opt/shared/out 3>&1", "/dev/fd/3", None),
            path("/opt/shared/out", false)
        );
        assert_eq!(
            query("tee /dev/stdout 1>&3 3>cache/out", "/dev/stdout", None),
            IoTarget::UnknownDescriptor {
                descriptor: "3".into()
            }
        );
        assert_eq!(
            query("tee /dev/fd/3 3>cache/out", "/dev/fd/3", None),
            path("/tmp/project/cache/out", true)
        );
    }

    #[test]
    fn combined_output_closure_and_moves_are_retained() {
        assert_eq!(
            query("tee /dev/stderr &> /opt/shared/out", "/dev/stderr", None),
            path("/opt/shared/out", false)
        );
        assert_eq!(
            query("tee /dev/fd/3 3>&-", "/dev/fd/3", None),
            IoTarget::Closed
        );
        assert_eq!(
            query("tee /dev/fd/3 3>cache/out 1>&3-", "/dev/fd/3", None),
            IoTarget::Closed
        );
        assert_eq!(
            query("tee /dev/stdout 3>cache/out 1>&3-", "/dev/stdout", None),
            path("/tmp/project/cache/out", true)
        );
    }

    #[test]
    fn implicit_pipe_stderr_duplication_is_after_explicit_opens() {
        assert_eq!(
            query("tee /dev/stderr >cache/out |& cat", "/dev/stderr", None),
            path("/tmp/project/cache/out", true)
        );
        assert_eq!(
            query(
                "tee /dev/stderr >cache/out 2>/dev/stderr |& cat",
                "/dev/stderr",
                Some(1)
            ),
            IoTarget::InheritedDescriptor {
                descriptor: "2".into()
            }
        );
        assert_eq!(
            query(
                "tee /dev/stderr >cache/out 2>other |& cat",
                "/dev/stderr",
                None
            ),
            path("/tmp/project/cache/out", true)
        );
        assert_eq!(
            query("tee /dev/stderr >cache/out | cat", "/dev/stderr", None),
            IoTarget::InheritedDescriptor {
                descriptor: "2".into()
            }
        );
    }
}
