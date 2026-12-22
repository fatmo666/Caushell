use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::sync::Arc;

use caushell_graph::{NodeId, NodeKind};
use caushell_parse::{CommandFact, CommandTokenKind, ParsedCommandArtifact, RedirectionKind};
use caushell_profile::{SessionBindings, exact_scalar_shell_parameter_reference_value};
use caushell_query::{
    CommandInvocationRef, ExecutionUnitHistoryQuery, ExecutionUnitRef, IoTarget, IoTargetQuery,
    PathContentProduceQuery, QuerySession,
};
use caushell_runner::FilesystemView;
use caushell_types::{
    CheckRequest, CommandSequenceNo, PathNamespaceEffect, PathTargetAccess, ProvenanceProduceKind, SemanticResolution,
    SessionId,
};

use crate::{
    path::{namespace::NamespaceResolver, normalize_shell_path, resolve_path_operand},
    support::{
        EffectiveStdinSource, RebasedBindingReplay, VariableBindingReplay,
        apply_visible_variable_bindings_before_span, effective_stdin_source,
        is_file_write_redirection_operator, redirection_parent_command_index,
        redirection_targets_stdin_payload,
    },
};

const MAX_LITERAL_CONTENT_TRACE_HOPS: usize = 8;

#[cfg(test)]
mod observed_record_tests {
    use super::StaticStreamEvidence;
    use caushell_types::*;
    fn output() -> StdoutRecordsEvidence {
        StdoutRecordsEvidence {
            producer_contract_sha256: None,
            node_id: "n".into(),
            producer_node_id: "p".into(),
            session_id: "s".into(),
            sequence_no: CommandSequenceNo(1),
            cwd: Some("/work".into()),
            complete: true,
            order: StreamRecordOrder::Exact,
            encoding: Some(StreamRecordEncoding::Nul),
            records: vec![ObservedStreamRecord {
                path_spelling: "a\nb".into(),
                bytes: b"a\nb\0".to_vec(),
            }],
            namespace_observations: vec![],
            missing_starting_point_observations: vec![],
            directory_observations: vec![],
            environment_observations: vec![],
            forwarded_by: vec![],
            gap: None,
        }
    }
    #[test]
    fn complete_ordered_bytes_enter_static_payload_without_escaping() {
        let mut p = output();
        assert_eq!(
            StaticStreamEvidence::from(&p).complete_text(),
            Some("a\nb\0".into())
        );
        p.records.clear();
        assert_eq!(
            StaticStreamEvidence::from(&p).complete_text(),
            Some(String::new())
        );
    }
    #[test]
    fn unordered_partial_and_non_utf8_records_never_become_exact_text() {
        let mut p = output();
        p.order = StreamRecordOrder::Unspecified;
        assert!(!StaticStreamEvidence::from(&p).complete);
        p.order = StreamRecordOrder::Exact;
        p.complete = false;
        assert!(StaticStreamEvidence::from(&p).complete_text().is_none());
        p.complete = true;
        p.records[0].bytes = vec![255];
        assert!(StaticStreamEvidence::from(&p).complete_text().is_none());
    }
}
const MAX_STATIC_FILE_EVENTS: usize = 256;

pub(crate) type PathMutationFilter<'a> = dyn Fn(&Path, Option<PathNamespaceEffect>) -> bool + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StaticFileContent {
    Unobserved,
    Known(String),
    Unknown,
}

pub(crate) fn matches_execution_filesystem(
    request: &CheckRequest,
    filesystem: &dyn FilesystemView,
) -> bool {
    request.shell_state_before.filesystem_identity.as_ref().is_some_and(|expected| {
        filesystem.execution_filesystem_identity().as_ref() == Some(expected)
    })
}

pub(crate) fn current_file_content_at_entry(
    request: &CheckRequest,
    filesystem: &dyn FilesystemView,
) -> Option<StaticFileContent> {
    // Start with the live view before applying earlier operations in this request.
    matches_execution_filesystem(request, filesystem).then_some(StaticFileContent::Unobserved)
}

pub(crate) fn static_file_content_for_resolved_path(
    namespace: &mut NamespaceResolver,
    path: &str,
    target: &str,
    source_content: &dyn Fn(&[&str]) -> StaticFileContent,
) -> StaticFileContent {
    let spelling = normalize_shell_path(path);
    if spelling == target {
        return source_content(&[target]);
    }
    if Path::new(path)
        .components()
        .any(|item| item == Component::ParentDir)
        && !matches!(
            namespace.resolve(&spelling, PathTargetAccess::Follow).0,
            SemanticResolution::Resolved { value } if value.concrete_path() == Some(target)
        )
    {
        // A physical parent lookup can select a different file than lexical normalization.
        return match source_content(&[&spelling]) {
            StaticFileContent::Unobserved => source_content(&[target]),
            _ => StaticFileContent::Unknown,
        };
    }
    source_content(&[&spelling, target])
}

/// Latest source-visible content, including writes whose bytes are unknown.
pub(crate) fn static_file_content_before_scoped_command(
    session: QuerySession<'_>,
    registry: &caushell_profile::ProfileRegistry,
    request: &caushell_types::CheckRequest,
    parsed: &ParsedCommandArtifact,
    before_command_index: usize,
    paths: &[&str],
    observations: &[(
        caushell_profile::ResolveInvocationArtifactResult,
        SessionBindings,
    )],
    cwds: &[caushell_runner::EffectiveCwd],
    initial: Option<StaticFileContent>,
    directory_entry_mutation: Option<&PathMutationFilter<'_>>,
    filesystem: Option<&Arc<dyn FilesystemView>>,
) -> StaticFileContent {
    if before_command_index > MAX_STATIC_FILE_EVENTS {
        return StaticFileContent::Unknown;
    }
    let mut state =
        initial.unwrap_or_else(|| historical_static_file_content(session, registry, request, paths));
    for index in 0..before_command_index {
        let Some((result, bindings)) = observations.get(index) else {
            return StaticFileContent::Unknown;
        };
        let cwd = cwds.get(index).and_then(|c| match c {
            caushell_runner::EffectiveCwd::Known(path) => Some(path.as_str()),
            _ => None,
        });
        let required_success = parsed.commands.get(before_command_index).is_some_and(|consumer| {
            parsed.success_required_before(&parsed.commands[index], consumer)
        });
        update_static_file_content(
            session,
            parsed,
            index,
            request.sequence_no,
            paths,
            result,
            bindings,
            cwd,
            request.home.as_deref(),
            required_success,
            directory_entry_mutation,
            filesystem,
            &mut state,
        );
    }
    state
}

fn historical_static_file_content(
    session: QuerySession<'_>,
    registry: &caushell_profile::ProfileRegistry,
    request: &caushell_types::CheckRequest,
    paths: &[&str],
) -> StaticFileContent {
    let history = ExecutionUnitHistoryQuery::new()
        .before_sequence(request.sequence_no)
        .execute(session);
    let units = history.execution_units();
    let start = units.len().saturating_sub(MAX_STATIC_FILE_EVENTS);
    let mut state = if start == 0 {
        StaticFileContent::Unobserved
    } else {
        StaticFileContent::Unknown
    };
    for unit in &units[start..] {
        let Ok(previous) = caushell_parse::parse_command(unit.raw_text(), unit.shell_kind()) else {
            state = StaticFileContent::Unknown;
            continue;
        };
        let bindings = SessionBindings::new();
        let cwd = unit.top_level().map(|c| c.cwd_before());
        for (index, command) in previous.commands.iter().enumerate() {
            let result = caushell_profile::resolve_invocation_artifact_with_bindings(
                registry,
                command,
                caushell_profile::InvocationRuntimeContext::new(),
                &bindings,
            );
            update_static_file_content(
                session,
                &previous,
                index,
                unit.root_command_sequence_no(),
                paths,
                &result,
                &bindings,
                cwd,
                request.home.as_deref(),
                false,
                None,
                None,
                &mut state,
            );
        }
    }
    state
}

fn observed_path_exclusion(
    filesystem: Option<&Arc<dyn FilesystemView>>,
    path: &str,
    root: &str,
    excluded_component: &str,
) -> bool {
    let Some(filesystem) = filesystem else {
        return false;
    };
    if !Path::new(path).strip_prefix(root).is_ok_and(|relative| {
        relative.components().any(|part| part == Component::Normal(excluded_component.as_ref()))
    }) {
        return false;
    }
    let (resolution, _) =
        NamespaceResolver::new(filesystem.clone()).resolve(path, PathTargetAccess::Follow);
    matches!(resolution, SemanticResolution::Resolved { value } if value.concrete_path() == Some(path))
}

fn update_static_file_content(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence: CommandSequenceNo,
    paths: &[&str],
    result: &caushell_profile::ResolveInvocationArtifactResult,
    bindings: &SessionBindings,
    cwd: Option<&str>,
    home: Option<&str>,
    required_success: bool,
    directory_entry_mutation: Option<&PathMutationFilter<'_>>,
    filesystem: Option<&Arc<dyn FilesystemView>>,
    state: &mut StaticFileContent,
) {
    use caushell_profile::{EffectKind, EffectTarget, ResolveInvocationArtifactResult};
    let command = &parsed.commands[command_index];
    let home = bindings.tilde_home_with_default(home);
    let base = cwd.unwrap_or("/");
    let bound = match result {
        ResolveInvocationArtifactResult::Resolved(r) => Some(&r.bound),
        ResolveInvocationArtifactResult::SelectionError { partial_bound, .. } => {
            partial_bound.as_ref()
        }
        _ => None,
    };
    let invokes_script = bound.is_some_and(|b| {
        b.effects.iter().any(|effect| {
            effect.kind == EffectKind::SourceScriptIntoCurrentShell
                || (effect.kind == EffectKind::ExecutePayload
                    && matches!(effect.target, EffectTarget::Slot(_) | EffectTarget::ImplicitInput(_)))
        })
    }) || command
        .command_name
        .as_deref()
        .is_some_and(|name| bindings.function_binding(name).is_some());
    // Explicit script execution has no file-effect summary at this level.
    if invokes_script {
        *state = StaticFileContent::Unknown;
    }
    let targets = crate::path::collect_invocation_mutation_targets(result, None, base, home);
    if targets
        .iter()
        .filter(|t| {
            matches!(
                t.operation,
                EffectKind::WritePath | EffectKind::MovePath | EffectKind::DeletePath
            )
        })
        .any(|t| {
            (t.cwd_dependent && cwd.is_none())
                || t.resolution.concrete_path().is_none_or(|target| {
                    let effect = bound.and_then(|invocation| invocation.effects.get(t.effect_index));
                    paths.iter().any(|path| {
                        caushell_query::path_is_within_root(path, target)
                            && !effect.and_then(|effect| effect.excluded_path_component)
                                .is_some_and(|component| {
                                    observed_path_exclusion(filesystem, path, target, component)
                                })
                    }) || directory_entry_mutation.is_some_and(|affects_entry| {
                        affects_entry(Path::new(target), effect.and_then(|effect| effect.namespace_effect))
                    })
                })
        })
    {
        *state = StaticFileContent::Unknown;
    }
    let redirects = parsed
        .redirections
        .iter()
        .filter(|r| redirection_parent_command_index(parsed, r) == Some(command_index))
        .collect::<Vec<_>>();
    let writes = redirects
        .iter()
        .copied()
        .filter(|r| {
            r.operator
                .as_deref()
                .is_some_and(is_file_write_redirection_operator)
        })
        .collect::<Vec<_>>();
    let mut matching = Vec::new();
    for redirection in &writes {
        let target = redirection.target.as_ref().and_then(|t| {
            resolve_materialized_path_operand(&t.text, t.quoted, &t.node_kind, base, home, bindings)
        });
        if target.is_none() && let (Some(cwd), Some(view)) = (cwd, filesystem)
            && let Some(fact) = crate::path::collect_redirection_path_fact(
                redirection, 0, cwd, home, Some(bindings), parsed.shell_kind,
            )
            && fact.literal_paths
            && let caushell_types::PathResolution::BoundedPathSet { roots, may_escape: false } =
                fact.resolution
            && !roots.is_empty()
        {
            let mut namespace = NamespaceResolver::new(view.clone());
            let disjoint = roots.iter().all(|root| {
                let (resolved, _) = namespace.resolve(root, PathTargetAccess::Follow);
                let SemanticResolution::Resolved { value } = resolved else { return false };
                value.concrete_path().is_some_and(|path| {
                    !paths.contains(&path) && !paths.contains(&root.as_str())
                        && !directory_entry_mutation.is_some_and(|affects| {
                            affects(Path::new(path), Some(PathNamespaceEffect::RegularFileWrite))
                        })
                })
            });
            if disjoint {
                continue;
            }
        }
        if target.is_none()
            || (cwd.is_none()
                && redirection
                    .target
                    .as_ref()
                    .is_some_and(|t| !std::path::Path::new(&t.text).is_absolute()))
        {
            *state = StaticFileContent::Unknown;
            return;
        }
        if target.as_deref().is_some_and(|target| {
            directory_entry_mutation.is_some_and(|affects_entry| {
                affects_entry(Path::new(target), Some(PathNamespaceEffect::RegularFileWrite))
            })
        }) {
            *state = StaticFileContent::Unknown;
            return;
        }
        if target.as_deref().is_some_and(|target| paths.contains(&target)) {
            matching.push(*redirection);
        }
    }
    if matching.is_empty() {
        return;
    }
    let opaque_output = invokes_script
        || bound.is_none_or(|b| {
            b.operation_semantics_unresolved
                || b.effects.iter().any(|effect| {
                    matches!(
                        effect.kind,
                        EffectKind::ExecutePayload
                            | EffectKind::ExecuteConfigDefinedTask
                            | EffectKind::ExecuteHook
                            | EffectKind::ExecuteImportedPackageLogic
                            | EffectKind::LoadInProcessCode
                            | EffectKind::DispatchCommand
                    )
                })
        });
    // Certify ordinary stdout routing; descriptor duplication stays unresolved.
    let simple = writes.iter().all(|r| {
        matches!(r.operator.as_deref(), Some(">" | ">|" | ">>"))
            && r.file_descriptor.as_deref().is_none_or(|fd| fd == "1")
    }) && redirects
        .iter()
        .all(|r| r.operator.as_deref().is_none_or(|op| !op.contains('&')))
        && !opaque_output
        && !command.in_pipeline
        && (required_success
            || (!command.guarded
                && !command.conditional_execution
                && command.control_flow_span.is_none()))
        && command.terminator != Some(caushell_parse::StatementTerminator::Background);
    if !simple {
        *state = StaticFileContent::Unknown;
        return;
    }
    let last = *matching.last().unwrap();
    let receives_stdout = writes.last().is_some_and(|r| r.span == last.span);
    let output = if receives_stdout {
        let mut stream_scope = parsed.clone();
        stream_scope.redirections.retain(|r| {
            redirection_parent_command_index(parsed, r) != Some(command_index)
                || !r
                    .operator
                    .as_deref()
                    .is_some_and(is_file_write_redirection_operator)
        });
        let self_contained_output =
            matches!(command.command_name.as_deref(), Some("printf" | "echo"))
                || (command.command_name.as_deref() == Some("cat")
                    && command.tokens.is_empty()
                    && effective_stdin_redirection(parsed, command_index).is_some_and(|r| {
                        matches!(
                            r.kind,
                            RedirectionKind::HereDoc | RedirectionKind::HereString
                        ) && r.content.as_ref().is_some_and(|c| {
                            c.quoted
                                || r.heredoc_start.as_ref().is_some_and(|start| start.quoted)
                                || (!c.text.contains('$') && !c.text.contains('`'))
                        })
                    }));
        if !self_contained_output {
            *state = StaticFileContent::Unknown;
            return;
        }
        scoped_stdout_evidence(
            session,
            &stream_scope,
            command_index,
            sequence,
            bindings,
            bindings,
            base,
            cwd.is_some(),
            home,
            MAX_LITERAL_CONTENT_TRACE_HOPS as u8,
        )
        .complete_text()
    } else {
        Some(String::new())
    };
    let append_only = matching.iter().all(|r| r.operator.as_deref() == Some(">>"));
    match (output, append_only) {
        (Some(text), false) => *state = StaticFileContent::Known(text),
        (Some(text), true) => match state {
            StaticFileContent::Known(previous) => previous.push_str(&text),
            _ => *state = StaticFileContent::Unknown,
        },
        _ => *state = StaticFileContent::Unknown,
    }
}

/// Static evidence about bytes carried by a shell input or output stream.
///
/// `complete` is deliberately independent of `known_fragments`: a complete
/// empty stream has no fragments, while an unknown stream may also have no
/// known fragments (or may contain some known fragments alongside unknown
/// input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StaticStreamEvidence {
    pub(crate) known_fragments: Vec<String>,
    pub(crate) complete: bool,
}

impl From<&caushell_types::StdoutRecordsEvidence> for StaticStreamEvidence {
    fn from(records: &caushell_types::StdoutRecordsEvidence) -> Self {
        // Do not use a producer's namespace failure to certify a quiet
        // payload, a bounded write, or an absent downstream operation.
        if !records.missing_starting_point_observations.is_empty() {
            return Self::unknown();
        }
        match records
            .complete_bytes()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(text) => Self::known(text),
            None => Self::unknown(),
        }
    }
}

impl StaticStreamEvidence {
    fn unknown() -> Self {
        Self {
            known_fragments: Vec::new(),
            complete: false,
        }
    }

    fn known(text: String) -> Self {
        Self {
            known_fragments: vec![text],
            complete: true,
        }
    }

    pub(crate) fn complete_text(self) -> Option<String> {
        self.complete.then(|| self.known_fragments.concat())
    }
}

fn base64_decode_stdout_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(command) = parsed.commands.get(command_index) else {
        return StaticStreamEvidence::unknown();
    };
    let Some(ignore_garbage) = base64_decode_mode(command) else {
        return StaticStreamEvidence::unknown();
    };
    let input_args = arg_tokens(command);
    // base64 accepts a single input operand. Unknown operands and partial
    // streams cannot certify the bytes of a decoded program.
    if input_args.len() > 1 {
        return StaticStreamEvidence::unknown();
    }
    let evidence = if input_args.is_empty()
        || input_args
            .first()
            .is_some_and(|arg| exact_output_field(arg, bindings).as_deref() == Some("-"))
    {
        static_stdin_evidence_for_scoped_command(
            session,
            parsed,
            command_index,
            sequence_no,
            bindings,
            scope_base_bindings,
            cwd,
            cwd_reliable,
            home,
            remaining_depth,
        )
    } else {
        let arg = input_args[0];
        let Some(path) = resolve_materialized_path_operand(
            &arg.text,
            arg.quoted,
            &arg.node_kind,
            cwd,
            home,
            bindings,
        ) else {
            return StaticStreamEvidence::unknown();
        };
        if !cwd_reliable
            && !std::path::Path::new(&materialize_token_text(&arg.text, bindings)).is_absolute()
        {
            return StaticStreamEvidence::unknown();
        }
        match known_literal_path_content_before_scoped_command_with_depth(
            session,
            parsed,
            command_index,
            &path,
            sequence_no,
            scope_base_bindings,
            cwd,
            home,
            0,
        )
        .or_else(|| {
            known_literal_path_content_before_sequence(session, &path, sequence_no, cwd, home)
        }) {
            Some(content) => StaticStreamEvidence::known(content),
            None => StaticStreamEvidence::unknown(),
        }
    };
    let Some(encoded) = evidence.complete_text() else {
        return StaticStreamEvidence::unknown();
    };
    if encoded.is_empty() {
        return StaticStreamEvidence::known(String::new());
    }
    match decode_base64_standard_to_utf8(&encoded, ignore_garbage) {
        Some(decoded) => StaticStreamEvidence::known(decoded),
        None => StaticStreamEvidence::unknown(),
    }
}

fn base64_decode_mode(command: &CommandFact) -> Option<bool> {
    let mut decode = false;
    let mut ignore_garbage = false;

    for token in &command.tokens {
        match token.kind {
            CommandTokenKind::Flag => match token.text.as_str() {
                "-d" | "--decode" => decode = true,
                "-i" | "--ignore-garbage" => ignore_garbage = true,
                _ => return None,
            },
            CommandTokenKind::Arg | CommandTokenKind::DashDash => {}
        }
    }

    decode.then_some(ignore_garbage)
}

fn decode_base64_standard_to_utf8(input: &str, ignore_garbage: bool) -> Option<String> {
    let mut values = Vec::new();
    let mut saw_padding = false;

    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }

        if byte == b'=' {
            saw_padding = true;
            values.push(None);
            continue;
        }

        let Some(value) = base64_standard_value(byte) else {
            if ignore_garbage {
                continue;
            }
            return None;
        };

        if saw_padding {
            return None;
        }
        values.push(Some(value));
    }

    if values.is_empty() || values.len() % 4 != 0 {
        return None;
    }

    let mut decoded = Vec::with_capacity(values.len() / 4 * 3);
    let chunk_count = values.len() / 4;
    for (chunk_index, chunk) in values.chunks_exact(4).enumerate() {
        let is_last = chunk_index + 1 == chunk_count;
        let first = chunk[0]?;
        let second = chunk[1]?;
        let third = chunk[2];
        let fourth = chunk[3];

        if (third.is_none() || fourth.is_none()) && !is_last {
            return None;
        }
        if third.is_none() && fourth.is_some() {
            return None;
        }

        let combined = ((first as u32) << 18)
            | ((second as u32) << 12)
            | ((third.unwrap_or(0) as u32) << 6)
            | (fourth.unwrap_or(0) as u32);

        decoded.push(((combined >> 16) & 0xff) as u8);
        if third.is_some() {
            decoded.push(((combined >> 8) & 0xff) as u8);
        }
        if fourth.is_some() {
            decoded.push((combined & 0xff) as u8);
        }
    }

    String::from_utf8(decoded).ok()
}

fn base64_standard_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Return known bytes and whether they describe the command's entire stdin.
///
/// This selects the effective stdin source:
/// an explicit stdin redirection takes precedence over pipeline input, and
/// when there are multiple stdin redirections the last one is effective.
pub(crate) fn static_stdin_evidence_for_scoped_command(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(_) = parsed.commands.get(command_index) else {
        return StaticStreamEvidence::unknown();
    };
    let cwd_reliable = cwd_reliable && !scope_has_prior_directory_transition(parsed, command_index);

    let source = effective_stdin_source(parsed, command_index);
    if source == EffectiveStdinSource::Closed {
        // A closed descriptor cannot supply executable bytes. This does not
        // assert that an attempted read succeeds or returns EOF at runtime.
        return StaticStreamEvidence {
            known_fragments: Vec::new(),
            complete: true,
        };
    }
    if matches!(source, EffectiveStdinSource::UnknownDescriptor(_)) {
        return StaticStreamEvidence::unknown();
    }
    if let EffectiveStdinSource::Redirect(index) = source {
        let redirection = &parsed.redirections[index];
        return match redirection.kind {
            RedirectionKind::HereDoc | RedirectionKind::HereString => {
                match static_inline_stdin_payload(
                    session,
                    parsed.shell_kind,
                    redirection,
                    sequence_no,
                    bindings,
                    cwd,
                    home,
                    remaining_depth,
                ) {
                    Some(payload) => StaticStreamEvidence {
                        known_fragments: vec![if redirection.kind == RedirectionKind::HereString {
                            format!("{payload}\n")
                        } else {
                            payload
                        }],
                        complete: true,
                    },
                    None => StaticStreamEvidence::unknown(),
                }
            }
            RedirectionKind::File => {
                let Some(target) = redirection.target.as_ref() else {
                    return StaticStreamEvidence::unknown();
                };
                if target.node_kind == "process_substitution" {
                    return process_substitution_evidence(
                        session,
                        &target.text,
                        parsed.shell_kind,
                        sequence_no,
                        bindings,
                        cwd,
                        cwd_reliable,
                        home,
                        remaining_depth,
                    );
                }
                let materialized_target = materialize_token_text(&target.text, bindings);
                if !cwd_reliable && !std::path::Path::new(&materialized_target).is_absolute() {
                    return StaticStreamEvidence::unknown();
                }
                let Some(path) = resolve_materialized_path_operand(
                    &target.text,
                    target.quoted,
                    &target.node_kind,
                    cwd,
                    home,
                    bindings,
                ) else {
                    return StaticStreamEvidence::unknown();
                };
                if path == "/dev/null" {
                    return StaticStreamEvidence::known(String::new());
                }
                match known_literal_path_content_before_scoped_command_with_depth(
                    session,
                    parsed,
                    command_index,
                    &path,
                    sequence_no,
                    scope_base_bindings,
                    cwd,
                    home,
                    0,
                )
                .or_else(|| {
                    known_literal_path_content_before_sequence(
                        session,
                        &path,
                        sequence_no,
                        cwd,
                        home,
                    )
                }) {
                    Some(content) => StaticStreamEvidence {
                        known_fragments: vec![content],
                        complete: true,
                    },
                    None => StaticStreamEvidence::unknown(),
                }
            }
        };
    }

    static_pipeline_input_evidence(
        session,
        parsed,
        command_index,
        sequence_no,
        bindings,
        scope_base_bindings,
        cwd,
        cwd_reliable,
        home,
        remaining_depth,
    )
}

fn static_pipeline_input_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(upstream_index) = pipeline_upstream_by_consumer(parsed)
        .get(&command_index)
        .copied()
    else {
        // A command outside a pipeline may inherit interactive or otherwise
        // ambient stdin, which is not evidence of an empty stream.
        return StaticStreamEvidence::unknown();
    };
    let upstream = &parsed.commands[upstream_index];
    if remaining_depth == 0 || upstream.control_flow_span.is_some() || upstream.guarded {
        return StaticStreamEvidence::unknown();
    }
    scoped_stdout_evidence(
        session,
        parsed,
        upstream_index,
        sequence_no,
        bindings,
        scope_base_bindings,
        cwd,
        cwd_reliable,
        home,
        remaining_depth.saturating_sub(1),
    )
}

fn scoped_stdout_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(command) = parsed.commands.get(command_index) else {
        return StaticStreamEvidence::unknown();
    };
    let Some(name @ ("printf" | "echo" | "pwd" | "cat" | "base64" | "bash" | "sh")) =
        command.command_name.as_deref()
    else {
        return StaticStreamEvidence::unknown();
    };
    let visible = {
        let visible = bindings.apply_before(
            bindings.base().clone(),
            parsed,
            command.span.start_byte,
            sequence_no,
        );
        let mut aliases = session
            .summary()
            .alias_bindings()
            .chain(visible.alias_bindings())
            .map(|binding| (binding.name.clone(), binding.clone()))
            .collect();
        for earlier in parsed.commands.iter().take(command_index) {
            super::apply_alias_command(&mut aliases, earlier, sequence_no);
        }
        if visible.function_binding(name).is_some() || aliases.contains_key(name) {
            return StaticStreamEvidence::unknown();
        }
        visible
    };
    let cwd_reliable = cwd_reliable && !scope_has_prior_directory_transition(parsed, command_index);
    if parsed.redirections.iter().any(|redirection| {
        redirection_parent_command_index(parsed, redirection) == Some(command_index)
            && !redirection_targets_stdin_payload(redirection)
    }) {
        return StaticStreamEvidence::unknown();
    }

    match command.command_name.as_deref() {
        Some("pwd")
            if parsed.shell_kind == caushell_types::ShellKind::Bash
                && cwd_reliable
                && command_index == 0
                && command.tokens.is_empty()
                && !command.command_name_runtime_data
                && caushell_profile::non_path_prefix_assignments(command).next().is_none()
                && visible.shell_state_uncertainty().is_none()
                && !visible.profile_has_alias_shadow("pwd")
                && visible.ordinary_native_lookup_available()
                && visible.get("PWD").is_some_and(|binding| {
                    matches!(&binding.value, caushell_profile::SessionValue::ExactScalar(path) if path == cwd)
                })
                && bindings.filesystem_view().is_some_and(|view| {
                    crate::path::namespace::directory_has_physical_spelling(view.clone(), cwd)
                }) =>
        {
            // Physical and logical modes print the same spelling here.
            // The caller still owns newline trimming and field splitting.
            StaticStreamEvidence::known(format!("{cwd}\n"))
        }
        Some("printf" | "echo") => {
            if command.tokens.iter().any(|token| {
                token.implicit_input_source.is_some()
                    || token.runtime_argument_domain.is_some()
                    || token_has_unresolved_expansion(token, bindings)
            }) {
                return StaticStreamEvidence::unknown();
            }
            let payloads = static_literal_stdout_payloads_for_command(command, bindings, parsed.shell_kind);
            if payloads.is_empty() {
                // Empty-output proof belongs to the native source decoder.
                return StaticStreamEvidence::unknown();
            }
            StaticStreamEvidence {
                known_fragments: payloads,
                complete: true,
            }
        }
        Some("cat") => cat_scoped_stdout_evidence(
            session,
            parsed,
            command_index,
            sequence_no,
            bindings,
            scope_base_bindings,
            cwd,
            cwd_reliable,
            home,
            remaining_depth,
        ),
        Some("base64") => base64_decode_stdout_evidence(
            session,
            parsed,
            command_index,
            sequence_no,
            bindings,
            scope_base_bindings,
            cwd,
            cwd_reliable,
            home,
            remaining_depth,
        ),
        Some("bash" | "sh") if remaining_depth > 0 => {
            let Some((payload, script_bindings)) =
                static_shell_payload_and_bindings(command, bindings)
            else {
                return StaticStreamEvidence::unknown();
            };
            let shell_kind = if command.command_name.as_deref() == Some("bash") {
                caushell_types::ShellKind::Bash
            } else {
                caushell_types::ShellKind::Sh
            };
            let Ok(child_parsed) = caushell_parse::parse_command(&payload, shell_kind) else {
                return StaticStreamEvidence::unknown();
            };
            let script_scope = RebasedBindingReplay {
                parent: bindings,
                bindings: script_bindings,
            };
            static_shell_stdout_evidence(
                session,
                &child_parsed,
                sequence_no,
                &script_scope,
                cwd,
                cwd_reliable,
                home,
                remaining_depth.saturating_sub(1),
            )
        }
        _ => StaticStreamEvidence::unknown(),
    }
}

fn cat_scoped_stdout_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(command) = parsed.commands.get(command_index) else {
        return StaticStreamEvidence::unknown();
    };
    if command
        .tokens
        .iter()
        .any(|token| token.kind == CommandTokenKind::Flag)
    {
        // Options such as -n, -b, and -s alter cat's output bytes.
        return StaticStreamEvidence::unknown();
    }
    let args = arg_tokens(command);
    if args.is_empty() {
        return static_stdin_evidence_for_scoped_command(
            session,
            parsed,
            command_index,
            sequence_no,
            bindings,
            scope_base_bindings,
            cwd,
            cwd_reliable,
            home,
            remaining_depth,
        );
    }

    let mut evidence = StaticStreamEvidence {
        known_fragments: Vec::new(),
        complete: true,
    };
    for arg in args {
        let part = if arg.node_kind == "process_substitution" {
            process_substitution_evidence(
                session,
                &arg.text,
                parsed.shell_kind,
                sequence_no,
                bindings,
                cwd,
                cwd_reliable,
                home,
                remaining_depth,
            )
        } else if let Some(path) = resolve_materialized_path_operand(
            &arg.text,
            arg.quoted,
            &arg.node_kind,
            cwd,
            home,
            bindings,
        ) {
            if !cwd_reliable
                && !std::path::Path::new(&materialize_token_text(&arg.text, bindings)).is_absolute()
            {
                StaticStreamEvidence::unknown()
            } else {
                match known_literal_path_content_before_sequence(
                    session,
                    &path,
                    sequence_no,
                    cwd,
                    home,
                ) {
                    Some(content) => StaticStreamEvidence {
                        known_fragments: vec![content],
                        complete: true,
                    },
                    None => StaticStreamEvidence::unknown(),
                }
            }
        } else {
            StaticStreamEvidence::unknown()
        };
        evidence.known_fragments.extend(part.known_fragments);
        evidence.complete &= part.complete;
    }
    evidence
}

pub(crate) fn process_substitution_evidence(
    session: QuerySession<'_>,
    text: &str,
    shell_kind: caushell_types::ShellKind,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let Some(inner) = text
        .strip_prefix("<(")
        .and_then(|inner| inner.strip_suffix(')'))
    else {
        return StaticStreamEvidence::unknown();
    };
    let Ok(parsed) = caushell_parse::parse_command(inner, shell_kind) else {
        return StaticStreamEvidence::unknown();
    };
    static_shell_stdout_evidence(
        session,
        &parsed,
        sequence_no,
        bindings,
        cwd,
        cwd_reliable,
        home,
        remaining_depth,
    )
}

/// One output contract for shell bodies, command substitutions and process
/// substitutions. Only terminal pipeline stages contribute to this stream.
fn static_shell_stdout_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    cwd_reliable: bool,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    if remaining_depth == 0
        || parsed.status != caushell_parse::ParseStatus::Complete
        || parsed.commands.iter().any(|command| {
            command.guarded
                || command.control_flow_span.is_some()
                || command.terminator == Some(caushell_parse::StatementTerminator::Background)
        })
        || parsed
            .redirections
            .iter()
            .any(|redirection| !redirection_targets_stdin_payload(redirection))
    {
        return StaticStreamEvidence::unknown();
    }
    let piped_outputs: std::collections::BTreeSet<_> = pipeline_upstream_by_consumer(parsed)
        .into_values()
        .collect();
    let mut evidence = StaticStreamEvidence::known(String::new());
    for index in 0..parsed.commands.len() {
        if piped_outputs.contains(&index) {
            continue;
        }
        let current = RebasedBindingReplay {
            parent: bindings,
            bindings: bindings.apply_before(
                bindings.base().clone(),
                parsed,
                parsed.commands[index].span.start_byte,
                sequence_no,
            ),
        };
        let part = scoped_stdout_evidence(
            session,
            parsed,
            index,
            sequence_no,
            &current,
            bindings,
            cwd,
            cwd_reliable,
            home,
            remaining_depth.saturating_sub(1),
        );
        evidence.known_fragments.extend(part.known_fragments);
        evidence.complete &= part.complete;
    }
    evidence
}

/// Complete-byte evidence for an already classified content-open target.
/// Descriptor routing is supplied by the shared I/O query, not guessed here.
pub(crate) fn static_io_target_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    target: &IoTarget,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    let cwd_reliable = !scope_has_prior_directory_transition(parsed, command_index);
    match target {
        IoTarget::Closed | IoTarget::Discard => StaticStreamEvidence {
            known_fragments: Vec::new(),
            complete: true,
        },
        IoTarget::InheritedDescriptor { descriptor } if descriptor == "0" => {
            // The snapshot selected the entry stream. Re-reading current fd 0
            // would incorrectly observe redirections applied after an fd copy.
            static_pipeline_input_evidence(
                session,
                parsed,
                command_index,
                sequence_no,
                bindings,
                scope_base_bindings,
                cwd,
                cwd_reliable,
                home,
                remaining_depth,
            )
        }
        IoTarget::InlineContent { redirection_index } => {
            let Some(redirection) = parsed.redirections.get(*redirection_index) else {
                return StaticStreamEvidence::unknown();
            };
            match static_inline_stdin_payload(
                session,
                parsed.shell_kind,
                redirection,
                sequence_no,
                bindings,
                cwd,
                home,
                remaining_depth,
            ) {
                Some(payload) => StaticStreamEvidence {
                    known_fragments: vec![if redirection.kind == RedirectionKind::HereString {
                        format!("{payload}\n")
                    } else {
                        payload
                    }],
                    complete: true,
                },
                None => StaticStreamEvidence::unknown(),
            }
        }
        IoTarget::ProcessSubstitution { redirection_index } => {
            let Some(token) = parsed
                .redirections
                .get(*redirection_index)
                .and_then(|redirection| redirection.target.as_ref())
            else {
                return StaticStreamEvidence::unknown();
            };
            process_substitution_evidence(
                session,
                &token.text,
                parsed.shell_kind,
                sequence_no,
                bindings,
                cwd,
                cwd_reliable,
                home,
                remaining_depth,
            )
        }
        IoTarget::Path {
            resolution,
            cwd_dependent,
        } => {
            if *cwd_dependent && !cwd_reliable {
                return StaticStreamEvidence::unknown();
            }
            let Some(path) = resolution.concrete_path() else {
                return StaticStreamEvidence::unknown();
            };
            immediate_file_write_evidence(
                session,
                parsed,
                command_index,
                path,
                sequence_no,
                scope_base_bindings,
                cwd,
                home,
                remaining_depth,
            )
        }
        IoTarget::Network { .. }
        | IoTarget::Pipeline
        | IoTarget::InheritedDescriptor { .. }
        | IoTarget::UnknownDescriptor { .. } => StaticStreamEvidence::unknown(),
    }
}

fn immediate_file_write_evidence(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    consumer: usize,
    path: &str,
    sequence_no: CommandSequenceNo,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> StaticStreamEvidence {
    // Terminal output cannot supply bytes to a later open for input.
    if path == IoTargetQuery::CONTROLLING_TERMINAL_PATH {
        return StaticStreamEvidence::unknown();
    }
    // Only a complete immediate replacement certifies this version. Older
    // literal fragments cannot certify bytes after an intervening writer.
    let Some(writer) = consumer.checked_sub(1) else {
        return StaticStreamEvidence::unknown();
    };
    let command = &parsed.commands[writer];
    if remaining_depth == 0
        || command.in_pipeline
        || command.guarded
        || command.control_flow_span.is_some()
        || command.terminator == Some(caushell_parse::StatementTerminator::Background)
        || parsed.redirections.iter().any(|redirection| {
            redirection_parent_command_index(parsed, redirection) == Some(writer)
                && matches!(redirection.operator.as_deref(), Some(">>" | "&>>"))
        })
    {
        return StaticStreamEvidence::unknown();
    }
    let target = super::content_io_target(
        parsed,
        Some(writer),
        None,
        &caushell_types::PathResolution::Concrete {
            path: "/dev/stdout".into(),
        },
        false,
        cwd,
        home,
        None,
    );
    if !matches!(target, IoTarget::Path { ref resolution, .. }
        if resolution.concrete_path() == Some(path))
    {
        return StaticStreamEvidence::unknown();
    }
    let current = RebasedBindingReplay {
        parent: scope_base_bindings,
        bindings: scope_base_bindings.apply_before(
            scope_base_bindings.base().clone(),
            parsed,
            command.span.start_byte,
            sequence_no,
        ),
    };
    let mut output = parsed.clone();
    output.redirections.retain(|redirection| {
        redirection_parent_command_index(parsed, redirection) != Some(writer)
            || redirection_targets_stdin_payload(redirection)
    });
    scoped_stdout_evidence(
        session,
        &output,
        writer,
        sequence_no,
        &current,
        scope_base_bindings,
        cwd,
        true,
        home,
        remaining_depth.saturating_sub(1),
    )
}

fn token_has_unresolved_expansion(
    token: &caushell_parse::CommandToken,
    bindings: &dyn VariableBindingReplay,
) -> bool {
    if matches!(token.node_kind.as_str(), "raw_string" | "ansi_c_string") {
        return false;
    }
    let text = token.text.as_str();
    if text.contains('$') || text.contains('`') {
        // Only an exact scalar reference is proven by the legacy materializer.
        // Mixed text can contain a resolved reference followed by an unknown
        // one, so leave it incomplete until it has richer fragment evidence.
        return exact_scalar_shell_parameter_reference_value(text, bindings).is_none();
    }
    false
}

fn static_shell_payload_and_bindings(
    command: &CommandFact,
    bindings: &dyn VariableBindingReplay,
) -> Option<(String, SessionBindings)> {
    if !matches!(command.command_name.as_deref(), Some("bash" | "sh")) {
        return None;
    }
    if command
        .tokens
        .iter()
        .any(|token| token.kind == CommandTokenKind::DashDash)
    {
        return None;
    }

    let tokens = command
        .tokens
        .iter()
        .filter(|token| token.kind != CommandTokenKind::DashDash)
        .collect::<Vec<_>>();
    if tokens.iter().any(|token| {
        token.implicit_input_source.is_some() || token.runtime_argument_domain.is_some()
    }) {
        return None;
    }
    let decoded = tokens
        .iter()
        .map(|token| {
            caushell_parse::decode_static_shell_argument(
                &token.text,
                token.quoted,
                &token.node_kind,
            )
        })
        .collect::<Option<Vec<_>>>()?;
    let script_index = shell_command_payload_arg_index(&decoded)?;
    let script = decoded.get(script_index)?.clone();

    // For `sh -c SCRIPT ARG0 ARG1 ...`, ARG0 becomes $0, and SCRIPT's $1
    // starts with ARG1. Do not splice argv into the script text: even metachar-
    // acters in a static argument remain data when the shell expands "$1".
    let mut script_bindings = bindings.base().clone();
    script_bindings.replace_positional_parameters_with_exact_scalars(
        decoded.iter().skip(script_index + 2).cloned(),
    );
    Some((script, script_bindings))
}

pub(crate) fn static_literal_stdout_payloads_for_command(
    command: &CommandFact,
    bindings: &dyn VariableBindingReplay,
    shell_kind: caushell_types::ShellKind,
) -> Vec<String> {
    // Runtime bytes are not the literal spelling of an unresolved expansion.
    if command
        .tokens
        .iter()
        .any(|token| token_has_unresolved_expansion(token, bindings))
    {
        return Vec::new();
    }
    match command.command_name.as_deref() {
        Some("printf") => printf_literal_payloads(command, bindings, shell_kind),
        Some("echo") => echo_literal_payload(command, bindings, shell_kind)
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn scope_has_prior_directory_transition(
    parsed: &ParsedCommandArtifact,
    command_index: usize,
) -> bool {
    parsed.commands.iter().take(command_index).any(|command| {
        matches!(
            command.command_name.as_deref(),
            Some("cd" | "pushd" | "popd")
        )
    })
}

pub(crate) fn materialize_static_token_text(
    text: &str,
    bindings: &dyn VariableBindingReplay,
) -> String {
    materialize_token_text(text, bindings)
}

pub(crate) fn materialize_static_token_command_substitutions(
    text: &str,
    substitutions: &[caushell_parse::CommandSubstitutionFact],
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    if substitutions.is_empty() {
        return Some(materialize_static_token_text(text, bindings));
    }

    let mut rendered = String::new();
    let mut cursor = 0usize;
    for substitution in substitutions {
        let relative_start = text.get(cursor..)?.find(&substitution.text)?;
        let start = cursor + relative_start;
        let end = start + substitution.text.len();
        rendered.push_str(text.get(cursor..start)?);
        rendered.push_str(&static_command_substitution_output(
            &substitution.text,
            session,
            shell_kind,
            sequence_no,
            bindings,
            cwd,
            home,
            remaining_depth,
        )?);
        cursor = end;
    }
    rendered.push_str(text.get(cursor..)?);

    // The substitution's bytes have already been expanded. Never reinterpret
    // a produced "$name" as another parameter reference.
    Some(rendered)
}

fn materialize_static_command_substitutions_for_text(
    text: &str,
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    let substitutions = caushell_parse::parse_command_substitutions(text, shell_kind).ok()?;
    materialize_static_token_command_substitutions(
        text,
        &substitutions,
        session,
        shell_kind,
        sequence_no,
        bindings,
        cwd,
        home,
        remaining_depth,
    )
}

pub(crate) fn static_command_substitution_output(
    text: &str,
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    static_command_substitution_output_with_cwd(text, session, shell_kind, sequence_no,
        bindings, cwd, home, remaining_depth, true)
}

pub(crate) fn static_command_substitution_output_with_cwd(
    text: &str,
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
    cwd_reliable: bool,
) -> Option<String> {
    let substitutions = caushell_parse::parse_command_substitutions(text, shell_kind).ok()?;
    let substitution = substitutions.first()?;
    let parsed = caushell_parse::parse_command(&substitution.body_text, shell_kind).ok()?;
    let output = static_shell_stdout_evidence(
        session,
        &parsed,
        sequence_no,
        bindings,
        cwd,
        cwd_reliable,
        home,
        remaining_depth,
    )
    .complete_text()?;
    // Shell command substitution strips trailing newlines, unlike <(...).
    // Binary NUL data is not representable by this text materializer.
    if output.contains('\0') {
        return None;
    }
    Some(output.trim_end_matches('\n').to_string())
}

pub(crate) fn known_literal_path_content_before_sequence(
    session: QuerySession<'_>,
    path: &str,
    before_sequence: CommandSequenceNo,
    cwd: &str,
    home: Option<&str>,
) -> Option<String> {
    known_literal_path_content_before_sequence_with_depth(
        session,
        path,
        before_sequence,
        cwd,
        home,
        0,
    )
}

pub(crate) fn known_literal_path_content_before_execution_unit(
    session: QuerySession<'_>,
    path: &str,
    before_execution_unit_node_id: &NodeId,
    cwd: &str,
    home: Option<&str>,
) -> Option<String> {
    known_literal_path_content_before_execution_unit_with_depth(
        session,
        path,
        before_execution_unit_node_id,
        cwd,
        home,
        0,
    )
}

pub(crate) fn known_literal_path_content_before_scoped_command(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    before_command_index: usize,
    path: &str,
    sequence_no: CommandSequenceNo,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
) -> Option<String> {
    known_literal_path_content_before_scoped_command_with_depth(
        session,
        parsed,
        before_command_index,
        path,
        sequence_no,
        scope_base_bindings,
        cwd,
        home,
        0,
    )
}

fn known_literal_path_content_before_scoped_command_with_depth(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    before_command_index: usize,
    path: &str,
    sequence_no: CommandSequenceNo,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_LITERAL_CONTENT_TRACE_HOPS
        || path == IoTargetQuery::CONTROLLING_TERMINAL_PATH
    {
        return None;
    }

    let mut latest_content = None;
    for (command_index, command) in parsed.commands.iter().enumerate() {
        if command_index >= before_command_index {
            break;
        }

        let bindings = scope_base_bindings.apply_before(
            scope_base_bindings.base().clone(),
            parsed,
            command.span.start_byte,
            sequence_no,
        );
        if let Some(content) = literal_content_written_by_scoped_command(
            session,
            parsed,
            command_index,
            path,
            sequence_no,
            &bindings,
            scope_base_bindings,
            cwd,
            home,
            depth + 1,
        ) {
            latest_content = Some(content);
        }
    }

    latest_content
}

fn known_literal_path_content_before_execution_unit_with_depth(
    session: QuerySession<'_>,
    path: &str,
    before_execution_unit_node_id: &NodeId,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_LITERAL_CONTENT_TRACE_HOPS
        || path == IoTargetQuery::CONTROLLING_TERMINAL_PATH
    {
        return None;
    }

    let produces = PathContentProduceQuery::new()
        .path(path)
        .produce_kind(ProvenanceProduceKind::PathWrite)
        .before_execution_unit_node_id(before_execution_unit_node_id.clone())
        .execute(session);

    for produce in produces.produces().iter().rev() {
        let unit = produce.execution_unit();
        let producer_cwd = unit
            .top_level()
            .map(|command| command.cwd_before())
            .unwrap_or(cwd);
        let base_bindings = producer_base_bindings(session, unit);
        if let Some(content) = literal_content_written_by_command(
            session,
            unit.raw_text(),
            unit.shell_kind(),
            produce.path(),
            unit.root_command_sequence_no(),
            producer_cwd,
            home,
            depth + 1,
            &base_bindings,
        ) {
            return Some(content);
        }
    }

    let Some(root_sequence) = session
        .graph()
        .get_node(before_execution_unit_node_id)
        .and_then(root_sequence_no_for_execution_unit_node)
    else {
        return None;
    };
    let same_sequence_floor = CommandSequenceNo::new(root_sequence.0.saturating_sub(1));
    let history = ExecutionUnitHistoryQuery::new()
        .after_sequence(same_sequence_floor)
        .before_execution_unit_node_id(before_execution_unit_node_id.clone())
        .execute(session);
    let mut bindings = SessionBindings::from_session_summary(session.summary());
    let mut latest_content = None;
    for unit in history.execution_units() {
        let producer_cwd = unit
            .top_level()
            .map(|command| command.cwd_before())
            .unwrap_or(cwd);
        if let Some(content) = literal_content_written_by_command(
            session,
            unit.raw_text(),
            unit.shell_kind(),
            path,
            unit.root_command_sequence_no(),
            producer_cwd,
            home,
            depth + 1,
            &bindings,
        ) {
            latest_content = Some(content);
        }

        if let Ok(parsed) = caushell_parse::parse_command(unit.raw_text(), unit.shell_kind()) {
            bindings = apply_visible_variable_bindings_before_span(
                bindings,
                &parsed,
                usize::MAX,
                unit.root_command_sequence_no(),
            );
        }
    }

    latest_content
}

fn root_sequence_no_for_execution_unit_node(
    node: &caushell_graph::GraphNode,
) -> Option<CommandSequenceNo> {
    match &node.kind {
        NodeKind::CommandInvocation { sequence_no, .. } => Some(*sequence_no),
        NodeKind::DerivedInvocation {
            root_command_sequence_no,
            ..
        } => Some(*root_command_sequence_no),
        _ => None,
    }
}

fn known_literal_path_content_before_sequence_with_depth(
    session: QuerySession<'_>,
    path: &str,
    before_sequence: CommandSequenceNo,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_LITERAL_CONTENT_TRACE_HOPS
        || path == IoTargetQuery::CONTROLLING_TERMINAL_PATH
    {
        return None;
    }

    let produces = PathContentProduceQuery::new()
        .path(path)
        .produce_kind(ProvenanceProduceKind::PathWrite)
        .before_sequence(before_sequence)
        .execute(session);

    for produce in produces.produces().iter().rev() {
        let unit = produce.execution_unit();
        let producer_cwd = unit
            .top_level()
            .map(|command| command.cwd_before())
            .unwrap_or(cwd);
        let base_bindings = producer_base_bindings(session, unit);
        if let Some(content) = literal_content_written_by_command(
            session,
            unit.raw_text(),
            unit.shell_kind(),
            produce.path(),
            unit.root_command_sequence_no(),
            producer_cwd,
            home,
            depth + 1,
            &base_bindings,
        ) {
            return Some(content);
        }
    }

    None
}

fn producer_base_bindings(
    session: QuerySession<'_>,
    unit: ExecutionUnitRef<'_>,
) -> SessionBindings {
    let bindings = SessionBindings::from_session_summary(session.summary());
    let Some(command) = unit.top_level() else {
        return bindings;
    };
    let Some(command_index) = top_level_command_index(command) else {
        return bindings;
    };
    let Some(raw_text) =
        request_anchor_raw_text(session, command.session_id(), command.sequence_no())
    else {
        return bindings;
    };
    let Ok(parsed) = caushell_parse::parse_command(raw_text, command.shell_kind()) else {
        return bindings;
    };
    let Some(producer_command) = parsed_command_for_top_level_index(&parsed, command_index)
        .or_else(|| {
            parsed.commands.iter().find(|candidate| {
                raw_text
                    .get(candidate.span.start_byte..candidate.span.end_byte)
                    .is_some_and(|text| text.trim() == command.raw_text().trim())
            })
        })
    else {
        return bindings;
    };

    let bindings = apply_visible_variable_bindings_before_span(
        bindings,
        &parsed,
        producer_command.span.start_byte,
        command.sequence_no(),
    );

    let Some(prelude) = raw_text.get(..producer_command.span.start_byte) else {
        return bindings;
    };
    let Ok(prelude_parsed) = caushell_parse::parse_command(prelude, command.shell_kind()) else {
        return bindings;
    };
    apply_visible_variable_bindings_before_span(
        bindings,
        &prelude_parsed,
        usize::MAX,
        command.sequence_no(),
    )
}

fn parsed_command_for_top_level_index(
    parsed: &ParsedCommandArtifact,
    command_index: usize,
) -> Option<&CommandFact> {
    let mut entries = Vec::new();
    for (index, command) in parsed.commands.iter().enumerate() {
        entries.push((command.span.start_byte, command.span.end_byte, Some(index)));
    }
    for assignment in &parsed.assignment_commands {
        entries.push((assignment.span.start_byte, assignment.span.end_byte, None));
    }

    entries.sort_by_key(|(start_byte, end_byte, _)| (*start_byte, *end_byte));
    let (_, _, parsed_command_index) = entries.get(command_index)?;
    parsed_command_index.and_then(|index| parsed.commands.get(index))
}

fn request_anchor_raw_text<'a>(
    session: QuerySession<'a>,
    session_id: &SessionId,
    sequence_no: CommandSequenceNo,
) -> Option<&'a str> {
    let node_id = caushell_runner::request_anchor_node_id_for(session_id, sequence_no);
    let node = session.graph().get_node(&node_id)?;
    match &node.kind {
        NodeKind::RequestAnchor { raw_text, .. } => Some(raw_text.as_str()),
        _ => None,
    }
}

fn top_level_command_index(command: CommandInvocationRef<'_>) -> Option<usize> {
    let prefix = format!(
        "command:{}:{}:",
        command.session_id().0,
        command.sequence_no().0
    );
    command.node_id().0.strip_prefix(&prefix)?.parse().ok()
}

fn literal_content_written_by_command(
    session: QuerySession<'_>,
    raw_text: &str,
    shell_kind: caushell_types::ShellKind,
    target_path: &str,
    write_sequence: CommandSequenceNo,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
    base_bindings: &dyn VariableBindingReplay,
) -> Option<String> {
    if let Some(content) =
        literal_heredoc_write_from_raw(raw_text, target_path, cwd, home, base_bindings)
    {
        return Some(content);
    }

    let parsed = caushell_parse::parse_command(raw_text, shell_kind).ok()?;

    for (command_index, command) in parsed.commands.iter().enumerate() {
        let bindings = base_bindings.apply_before(
            base_bindings.base().clone(),
            &parsed,
            command.span.start_byte,
            write_sequence,
        );
        if let Some(content) = literal_content_written_by_scoped_command(
            session,
            &parsed,
            command_index,
            target_path,
            write_sequence,
            &bindings,
            base_bindings,
            cwd,
            home,
            depth,
        ) {
            return Some(content);
        }
    }

    None
}

fn literal_content_written_by_scoped_command(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    target_path: &str,
    write_sequence: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    let command = parsed.commands.get(command_index)?;
    match command.command_name.as_deref() {
        Some("printf" | "echo") => {
            if command_writes_path(parsed, command_index, target_path, cwd, home, bindings) {
                return static_literal_stdout_payloads_for_command(command, bindings, parsed.shell_kind)
                    .into_iter()
                    .next();
            }
        }
        Some("cat") => {
            if command_writes_path(parsed, command_index, target_path, cwd, home, bindings) {
                return cat_literal_payload_or_source_content(
                    session,
                    parsed,
                    command_index,
                    write_sequence,
                    bindings,
                    scope_base_bindings,
                    cwd,
                    home,
                    depth,
                );
            }
        }
        Some("cp" | "mv") => {
            return copy_or_move_source_content(
                session,
                parsed,
                command_index,
                target_path,
                write_sequence,
                bindings,
                scope_base_bindings,
                cwd,
                home,
                depth,
            );
        }
        _ => {}
    }

    None
}

fn literal_heredoc_write_from_raw(
    raw_text: &str,
    target_path: &str,
    cwd: &str,
    home: Option<&str>,
    bindings: &dyn VariableBindingReplay,
) -> Option<String> {
    let (first_line, body) = raw_text.split_once('\n')?;
    if !first_line.trim_start().starts_with("cat ") {
        return None;
    }

    let delimiter_token = token_after_operator(first_line, "<<")?;
    let delimiter = delimiter_token
        .trim_matches('\'')
        .trim_matches('"')
        .to_string();
    if delimiter.is_empty() {
        return None;
    }

    let redirect_target_token = token_after_operator(first_line, ">")?;
    let redirect_target = resolve_materialized_path_operand(
        redirect_target_token,
        false,
        "word",
        cwd,
        home,
        bindings,
    )?;
    if redirect_target != target_path {
        return None;
    }

    let mut lines = Vec::new();
    for line in body.lines() {
        if line == delimiter {
            return Some(lines.join("\n"));
        }
        lines.push(line);
    }

    None
}

fn token_after_operator<'a>(line: &'a str, operator: &str) -> Option<&'a str> {
    let start = line.find(operator)? + operator.len();
    let rest = line[start..].trim_start();
    if rest.starts_with(operator) {
        return None;
    }
    rest.split_whitespace().next()
}

fn command_writes_path(
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    target_path: &str,
    cwd: &str,
    home: Option<&str>,
    bindings: &dyn VariableBindingReplay,
) -> bool {
    parsed.redirections.iter().any(|redirection| {
        redirection_parent_command_index(parsed, redirection) == Some(command_index)
            && redirection
                .operator
                .as_deref()
                .is_some_and(is_file_write_redirection_operator)
            && redirection.target.as_ref().is_some_and(|target| {
                resolve_materialized_path_operand(
                    &target.text,
                    target.quoted,
                    &target.node_kind,
                    cwd,
                    home,
                    bindings,
                )
                .as_deref()
                    == Some(target_path)
            })
    })
}

fn effective_stdin_redirection(
    parsed: &ParsedCommandArtifact,
    command_index: usize,
) -> Option<&caushell_parse::RedirectionFact> {
    match effective_stdin_source(parsed, command_index) {
        EffectiveStdinSource::Redirect(index) => parsed.redirections.get(index),
        _ => None,
    }
}

fn static_inline_stdin_payload(
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    redirection: &caushell_parse::RedirectionFact,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    let content = redirection.content.as_ref()?;
    match redirection.kind {
        RedirectionKind::HereString if content.quoted => Some(content.text.clone()),
        RedirectionKind::HereString => materialize_unquoted_herestring_content(
            session,
            shell_kind,
            &content.text,
            sequence_no,
            bindings,
            cwd,
            home,
            remaining_depth,
        ),
        RedirectionKind::HereDoc
            if redirection
                .heredoc_start
                .as_ref()
                .is_some_and(|start| start.quoted) =>
        {
            Some(content.text.clone())
        }
        RedirectionKind::HereDoc => materialize_unquoted_heredoc_content(
            session,
            shell_kind,
            &content.text,
            sequence_no,
            bindings,
            cwd,
            home,
            remaining_depth,
        ),
        RedirectionKind::File => None,
    }
}

fn materialize_unquoted_heredoc_content(
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    text: &str,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    let mut rendered = String::with_capacity(text.len());

    for line in text.split_inclusive('\n') {
        let (body, newline) = line
            .strip_suffix('\n')
            .map(|body| (body, "\n"))
            .unwrap_or((line, ""));
        rendered.push_str(&materialize_unquoted_heredoc_line(
            session,
            shell_kind,
            body,
            sequence_no,
            bindings,
            cwd,
            home,
            remaining_depth,
        )?);
        rendered.push_str(newline);
    }

    Some(rendered)
}

fn materialize_unquoted_heredoc_line(
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    line: &str,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    let rendered = materialize_static_command_substitutions_for_text(
        line,
        session,
        shell_kind,
        sequence_no,
        bindings,
        cwd,
        home,
        remaining_depth,
    )?;

    is_static_unquoted_inline_shell_text(&rendered).then_some(rendered)
}

fn materialize_unquoted_herestring_content(
    session: QuerySession<'_>,
    shell_kind: caushell_types::ShellKind,
    text: &str,
    sequence_no: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    remaining_depth: u8,
) -> Option<String> {
    let rendered = materialize_static_command_substitutions_for_text(
        text,
        session,
        shell_kind,
        sequence_no,
        bindings,
        cwd,
        home,
        remaining_depth,
    )?;

    let unescaped = unescape_static_unquoted_shell_word(&rendered)?;
    is_static_unquoted_inline_shell_text(&unescaped).then_some(unescaped)
}

fn is_static_unquoted_inline_shell_text(text: &str) -> bool {
    !text.contains('\\') && !contains_unescaped_dynamic_shell_syntax(text)
}

fn unescape_static_unquoted_shell_word(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();

    while let Some(ch) = chars.next() {
        if ch != '\\' {
            if matches!(ch, '$' | '`') {
                return None;
            }
            out.push(ch);
            continue;
        }

        let escaped = chars.next()?;
        if escaped == '\n' {
            continue;
        }
        out.push(escaped);
    }

    Some(out)
}

fn contains_unescaped_dynamic_shell_syntax(text: &str) -> bool {
    let mut escaped = false;
    for ch in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if matches!(ch, '$' | '`') {
            return true;
        }
    }

    escaped
}

fn pipeline_upstream_by_consumer(parsed: &ParsedCommandArtifact) -> BTreeMap<usize, usize> {
    let mut upstream = BTreeMap::new();

    for group in super::pipeline::collect_pipeline_groups(parsed) {
        for pair in group.commands.windows(2) {
            let [producer, consumer] = pair else {
                continue;
            };
            upstream.insert(consumer.command_index, producer.command_index);
        }
    }

    upstream
}

fn cat_literal_payload_or_source_content(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    write_sequence: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    let command = parsed.commands.get(command_index)?;
    let args = arg_tokens(command);
    if args.is_empty() {
        let payloads: Vec<String> = effective_stdin_redirection(parsed, command_index)
            .into_iter()
            .filter_map(|redirection| {
                redirection
                    .content
                    .as_ref()
                    .map(|content| content.text.clone())
            })
            .collect();
        return (!payloads.is_empty()).then(|| payloads.join("\n"));
    }

    if args.len() == 1 {
        let source_path = resolve_materialized_path_operand(
            &args[0].text,
            args[0].quoted,
            &args[0].node_kind,
            cwd,
            home,
            bindings,
        )?;
        if let Some(content) = known_literal_path_content_before_scoped_command_with_depth(
            session,
            parsed,
            command_index,
            &source_path,
            write_sequence,
            scope_base_bindings,
            cwd,
            home,
            depth,
        ) {
            return Some(content);
        }
        return known_literal_path_content_before_sequence_with_depth(
            session,
            &source_path,
            write_sequence,
            cwd,
            home,
            depth,
        );
    }

    None
}

fn copy_or_move_source_content(
    session: QuerySession<'_>,
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    target_path: &str,
    write_sequence: CommandSequenceNo,
    bindings: &dyn VariableBindingReplay,
    scope_base_bindings: &dyn VariableBindingReplay,
    cwd: &str,
    home: Option<&str>,
    depth: usize,
) -> Option<String> {
    let command = parsed.commands.get(command_index)?;
    let args = arg_tokens(command);
    if args.len() != 2 {
        return None;
    }

    let source_path = resolve_materialized_path_operand(
        &args[0].text,
        args[0].quoted,
        &args[0].node_kind,
        cwd,
        home,
        bindings,
    )?;
    let destination_path = resolve_materialized_path_operand(
        &args[1].text,
        args[1].quoted,
        &args[1].node_kind,
        cwd,
        home,
        bindings,
    )?;
    if destination_path != target_path {
        return None;
    }

    if let Some(content) = known_literal_path_content_before_scoped_command_with_depth(
        session,
        parsed,
        command_index,
        &source_path,
        write_sequence,
        scope_base_bindings,
        cwd,
        home,
        depth,
    ) {
        return Some(content);
    }

    known_literal_path_content_before_sequence_with_depth(
        session,
        &source_path,
        write_sequence,
        cwd,
        home,
        depth,
    )
}

fn resolve_materialized_path_operand(
    text: &str,
    quoted: bool,
    node_kind: &str,
    cwd: &str,
    home: Option<&str>,
    bindings: &dyn VariableBindingReplay,
) -> Option<String> {
    let materialized = materialize_token_text(text, bindings);
    let node_kind = if materialized != text {
        "word"
    } else {
        node_kind
    };
    resolve_path_operand(&materialized, quoted, node_kind, cwd, home)
}

fn arg_tokens(command: &CommandFact) -> Vec<&caushell_parse::CommandToken> {
    command
        .tokens
        .iter()
        .filter(|token| token.kind == CommandTokenKind::Arg)
        .collect()
}

fn printf_literal_payloads(
    command: &CommandFact,
    bindings: &dyn VariableBindingReplay,
    shell_kind: caushell_types::ShellKind,
) -> Vec<String> {
    let Some(args) = command
        .tokens
        .iter()
        .map(|token| exact_output_field(token, bindings))
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    native_stdout_text(command, bindings, shell_kind, &args).into_iter().collect()
}

// Output bytes are known only when the shell produces exactly one known argv
// field. In particular, a glob's spelling is not its emitted filename list.
fn exact_output_field(
    token: &caushell_parse::CommandToken,
    bindings: &dyn VariableBindingReplay,
) -> Option<String> {
    if token.implicit_input_source.is_some() || token.runtime_argument_domain.is_some() {
        return None;
    }
    if !token.runtime_data
        && !matches!(token.node_kind.as_str(), "raw_string" | "ansi_c_string")
        && let Some(_value) = exact_scalar_shell_parameter_reference_value(&token.text, bindings)
    {
        // Reuse the field materializer: known unquoted safe scalars
        // remain exact, but splittable/globbable values do not.
        let fields = caushell_profile::materialize_exact_shell_parameter_reference_fields(
            &token.text,
            token.quoted,
            bindings.base(),
        )?;
        let [field] = fields.as_slice() else {
            return None;
        };
        return Some(field.text.clone());
    }
    let argument = caushell_profile::ProjectedArg {
        word_context: Default::default(),
        text: token.text.clone(),
        quoted: token.quoted,
        node_kind: token.node_kind.clone(),
        span: token.span.clone(),
        implicit_input_source: None,
        runtime_argument_domain: None,
        runtime_data: token.runtime_data,
        substitution_shape: None,
        native_region_field: None,
        lexical_field_prefix: None,
        kind: caushell_profile::ProjectedArgKind::Positional,
    };
    caushell_profile::argument_structure(&argument)
        .exact_value()
        .map(str::to_owned)
}

fn native_stdout_text(
    command: &CommandFact,
    bindings: &dyn VariableBindingReplay,
    shell_kind: caushell_types::ShellKind,
    args: &[String],
) -> Option<String> {
    use caushell_profile::{CommandLookupDomain, NativeOutputOrigin, NativeStdoutSource};
    let name = command.command_name.as_deref()?;
    let domain = bindings.command_lookup_domain();
    if matches!(domain, CommandLookupDomain::Shell) && bindings.function_binding(name).is_some() {
        return None;
    }
    let origin = NativeOutputOrigin::for_execution(shell_kind, domain);
    let source = match name {
        "printf" => NativeStdoutSource::Printf(origin),
        "echo" => NativeStdoutSource::Echo(origin),
        _ => return None,
    };
    let bytes = caushell_profile::decode_native_stdout(source, args)?;
    // String retains NUL (needed by xargs -0), but cannot carry invalid UTF8.
    // Never re-encode bytes or truncate a source at NUL.
    String::from_utf8(bytes).ok()
}

fn echo_literal_payload(
    command: &CommandFact,
    bindings: &dyn VariableBindingReplay,
    shell_kind: caushell_types::ShellKind,
) -> Option<String> {
    let args = command
        .tokens
        .iter()
        .map(|t| exact_output_field(t, bindings))
        .collect::<Option<Vec<_>>>()?;
    native_stdout_text(command, bindings, shell_kind, &args)
}

fn materialize_token_text(text: &str, bindings: &dyn VariableBindingReplay) -> String {
    if let Some(value) = exact_scalar_shell_parameter_reference_value(text, bindings) {
        return value;
    }

    text.to_string()
}

fn shell_command_payload_arg_index(args: &[String]) -> Option<usize> {
    for (index, arg) in args.iter().enumerate() {
        if arg == "-c" {
            return Some(index + 1);
        }

        if !arg.starts_with('-') || arg == "--" {
            break;
        }

        if let Some(cluster) = arg.strip_prefix('-') {
            if !arg.starts_with("--")
                && cluster.len() > 1
                && cluster.chars().all(|ch| ch.is_ascii_alphabetic())
                && cluster.contains('c')
            {
                return Some(index + 1);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn render_static_printf_payload(format: &str, args: &[String]) -> Option<String> {
        let mut argv = vec![format.to_owned()];
        argv.extend_from_slice(args);
        String::from_utf8(caushell_profile::decode_native_stdout(
            caushell_profile::NativeStdoutSource::Printf(
                caushell_profile::NativeOutputOrigin::BashBuiltin,
            ),
            &argv,
        )?)
        .ok()
    }

    #[test]
    fn native_stdout_origin_is_the_producer_scope_not_the_binding_default() {
        let graph = caushell_graph::SessionGraph::new();
        let summary = caushell_types::SessionSummary::new();
        for (shell, domain, complete) in [
            (
                caushell_types::ShellKind::Bash,
                caushell_profile::CommandLookupDomain::Shell,
                true,
            ),
            (
                caushell_types::ShellKind::Sh,
                caushell_profile::CommandLookupDomain::Shell,
                false,
            ),
            (
                caushell_types::ShellKind::Bash,
                caushell_profile::CommandLookupDomain::External,
                false,
            ),
        ] {
            let parsed = caushell_parse::parse_command(r"printf 'A\cB' | sh", shell).unwrap();
            let mut bindings = SessionBindings::new();
            bindings.set_command_lookup_domain(domain);
            let evidence = static_stdin_evidence_for_scoped_command(
                QuerySession::new(&graph, &summary),
                &parsed,
                1,
                CommandSequenceNo(0),
                &bindings,
                &bindings,
                "/",
                true,
                None,
                4,
            );
            assert_eq!(evidence.complete, complete, "{shell:?}");
            if complete {
                assert_eq!(evidence.complete_text(), Some("A\\cB".into()));
            }
        }
        let parsed=caushell_parse::parse_command("printf | sh",caushell_types::ShellKind::Bash).unwrap();
        let mut bindings=SessionBindings::new();
        bindings.set_command_lookup_domain(caushell_profile::CommandLookupDomain::Unknown);
        let evidence=static_stdin_evidence_for_scoped_command(
            QuerySession::new(&graph,&summary),&parsed,1,CommandSequenceNo(0),&bindings,&bindings,"/",true,None,4,
        );
        assert!(!evidence.complete,"unknown lookup must not borrow the empty printf case");
    }

    #[test]
    fn native_stdout_text_bridge_preserves_utf8_and_refuses_unrepresentable_bytes() {
        assert_eq!(
            stdin_evidence_for(r"printf '\xc3\xa9' | sh", 1).complete_text(),
            Some("é".into())
        );
        assert_eq!(stdin_evidence_for(r"printf 'A\0B' | sh",1).complete_text(),Some("A\0B".into()));
        for command in [r"printf '\xff' | sh",r"printf '\u0041' | sh"] {
            assert!(
                stdin_evidence_for(command, 1).complete_text().is_none(),
                "{command}"
            );
        }
    }

    fn stdin_evidence_for(raw_command: &str, target_index: usize) -> StaticStreamEvidence {
        stdin_evidence_for_with_cwd_reliability(raw_command, target_index, true)
    }

    fn stdin_evidence_for_with_bindings(
        raw_command: &str,
        target_index: usize,
        bindings: &dyn VariableBindingReplay,
    ) -> StaticStreamEvidence {
        stdin_evidence_for_with_bindings_and_cwd_reliability(
            raw_command,
            target_index,
            bindings,
            true,
        )
    }

    fn stdin_evidence_for_with_cwd_reliability(
        raw_command: &str,
        target_index: usize,
        cwd_reliable: bool,
    ) -> StaticStreamEvidence {
        stdin_evidence_for_with_bindings_and_cwd_reliability(
            raw_command,
            target_index,
            &SessionBindings::new(),
            cwd_reliable,
        )
    }

    fn stdin_evidence_for_with_bindings_and_cwd_reliability(
        raw_command: &str,
        target_index: usize,
        bindings: &dyn VariableBindingReplay,
        cwd_reliable: bool,
    ) -> StaticStreamEvidence {
        let parsed = caushell_parse::parse_command(raw_command, caushell_types::ShellKind::Bash)
            .expect("command should parse");
        let graph = caushell_graph::SessionGraph::new();
        let summary = caushell_types::SessionSummary::new();
        let session = QuerySession::new(&graph, &summary);
        static_stdin_evidence_for_scoped_command(
            session,
            &parsed,
            target_index,
            CommandSequenceNo::new(0),
            bindings,
            bindings,
            "/",
            cwd_reliable,
            None,
            4,
        )
    }

    fn graph_with_known_items_file(path: &str) -> caushell_graph::SessionGraph {
        use caushell_graph::{Edge, EdgeKind, GraphNode, NodeId, SessionGraph};
        use caushell_types::{
            ProvenanceArtifact, ProvenanceDomainLabel, ProvenanceEdgeSemantics,
            ProvenanceProduceKind, ResolvedPathPurpose, ResolvedPathRole, SessionId,
        };

        let mut graph = SessionGraph::new();
        let command_node_id = NodeId::new("command:sess-1:1");
        let artifact_node_id = NodeId::new(format!("artifact:path-content:{path}"));
        let _ = graph.add_command_invocation(
            command_node_id.clone(),
            SessionId::new("sess-1"),
            CommandSequenceNo::new(1),
            "printf 'safe\\n' > /tmp/project/items",
            "/tmp/project",
            caushell_types::ShellKind::Bash,
        );
        let _ = graph.add_node(GraphNode::new_provenance_artifact(
            artifact_node_id.clone(),
            ProvenanceArtifact::PathContent {
                path: path.to_string(),
                version: None,
            },
        ));
        let _ = graph.add_edge(Edge::with_semantics(
            command_node_id,
            artifact_node_id,
            EdgeKind::Produces,
            ProvenanceEdgeSemantics::Produce {
                produce_kind: ProvenanceProduceKind::PathWrite,
                slot_name: Some("redirect_target_0".to_string()),
                normalized_command_name: None,
                domain_label: Some(ProvenanceDomainLabel::Path {
                    role: ResolvedPathRole::Write,
                    purpose: Some(ResolvedPathPurpose::GenericOperand),
                }),
            },
        ));
        graph
    }

    fn stdin_evidence_with_graph_and_cwd_reliability(
        graph: &caushell_graph::SessionGraph,
        raw_command: &str,
        target_index: usize,
        cwd: &str,
        cwd_reliable: bool,
    ) -> StaticStreamEvidence {
        let parsed = caushell_parse::parse_command(raw_command, caushell_types::ShellKind::Bash)
            .expect("command should parse");
        let summary = caushell_types::SessionSummary::new();
        let session = QuerySession::new(graph, &summary);
        let bindings = SessionBindings::new();
        static_stdin_evidence_for_scoped_command(
            session,
            &parsed,
            target_index,
            CommandSequenceNo::new(2),
            &bindings,
            &bindings,
            cwd,
            cwd_reliable,
            None,
            4,
        )
    }

    fn shell_output_for(text: &str) -> StaticStreamEvidence {
        let parsed = caushell_parse::parse_command(text, caushell_types::ShellKind::Bash).unwrap();
        let graph = caushell_graph::SessionGraph::new();
        let summary = caushell_types::SessionSummary::new();
        let bindings = SessionBindings::new();
        static_shell_stdout_evidence(
            QuerySession::new(&graph, &summary),
            &parsed,
            CommandSequenceNo::new(1),
            &bindings,
            "/tmp/project",
            true,
            None,
            8,
        )
    }

    fn substitution_output_for(text: &str) -> Option<String> {
        let graph = caushell_graph::SessionGraph::new();
        let summary = caushell_types::SessionSummary::new();
        let bindings = SessionBindings::new();
        static_command_substitution_output(
            text,
            QuerySession::new(&graph, &summary),
            caushell_types::ShellKind::Bash,
            CommandSequenceNo::new(1),
            &bindings,
            "/tmp/project",
            None,
            8,
        )
    }

    #[test]
    fn shell_output_counts_only_terminal_pipeline_stages() {
        for (command, expected) in [
            ("printf abc | cat", "abc"),
            ("printf abc | cat | cat", "abc"),
            ("printf a; printf b | cat; printf c", "abc"),
            ("sh -c 'printf abc | cat'", "abc"),
        ] {
            assert_eq!(
                shell_output_for(command).complete_text().as_deref(),
                Some(expected),
                "{command}"
            );
        }
    }

    #[test]
    fn incomplete_or_transformed_output_is_not_its_known_input() {
        for command in [
            "printf abc | base64",
            "printf abc | tr a z",
            "printf abc | unknown-command",
            "printf abc; cat /unknown",
            "printf abc | cat /unknown",
            "printf abc > /tmp/output",
            "printf abc 2>&1",
            "printf abc &",
            "printf abc && printf def",
        ] {
            assert!(!shell_output_for(command).complete, "{command}");
        }
        assert_eq!(substitution_output_for("$(printf abc | base64)"), None);
        assert_eq!(substitution_output_for("$(printf abc; cat /unknown)"), None);
        assert_eq!(
            substitution_output_for("$(printf abc > /tmp/out; printf def)"),
            None
        );
    }

    #[test]
    fn substitution_newlines_are_not_process_substitution_newlines() {
        assert_eq!(
            substitution_output_for("$(printf 'abc\\n\\n' | cat)"),
            Some("abc".into())
        );
        assert_eq!(substitution_output_for("$(printf '')"), Some(String::new()));
        assert_eq!(
            shell_output_for("printf 'abc\\n\\n' | cat").complete_text(),
            Some("abc\n\n".into())
        );
        let graph = caushell_graph::SessionGraph::new();
        let summary = caushell_types::SessionSummary::new();
        let bindings = SessionBindings::new();
        let process = process_substitution_evidence(
            QuerySession::new(&graph, &summary),
            "<(printf 'abc\\n\\n' | cat)",
            caushell_types::ShellKind::Bash,
            CommandSequenceNo::new(1),
            &bindings,
            "/tmp/project",
            true,
            None,
            8,
        );
        assert_eq!(process.complete_text(), Some("abc\n\n".into()));
    }

    #[test]
    fn base64_output_requires_complete_input_evidence() {
        assert_eq!(
            shell_output_for("printf ZWNobwo= | base64 -d").complete_text(),
            Some("echo\n".into()),
        );
        assert_eq!(
            shell_output_for("printf ZWNobwo= | base64 -d | cat").complete_text(),
            Some("echo\n".into()),
        );
        assert_eq!(
            shell_output_for("printf '' | base64 -d").complete_text(),
            Some(String::new()),
        );
        assert!(!shell_output_for("cat <(printf ZWNobwo=; cat /unknown) | base64 -d").complete);
        assert!(!shell_output_for("printf ZWNobwo= | base64 -d first second").complete);
    }

    #[test]
    fn complete_empty_stream_is_distinct_from_unknown() {
        assert_eq!(
            StaticStreamEvidence::known(String::new()).complete_text(),
            Some(String::new())
        );
        assert_eq!(StaticStreamEvidence::unknown().complete_text(), None);
        assert_eq!(
            StaticStreamEvidence {
                known_fragments: vec!["known".into()],
                complete: false
            }
            .complete_text(),
            None,
        );
    }

    #[test]
    fn stdin_evidence_distinguishes_known_empty_from_unknown() {
        let known_empty = stdin_evidence_for("printf '' | xargs", 1);
        assert!(known_empty.complete);
        assert_eq!(known_empty.known_fragments.concat(), "");

        let unknown = stdin_evidence_for("printf '%s' \"$UNBOUND\" | xargs", 1);
        assert!(!unknown.complete);
        assert!(unknown.known_fragments.is_empty());
    }

    #[test]
    fn relative_redirected_file_is_unknown_after_directory_transition() {
        let graph = graph_with_known_items_file("/tmp/project/items");
        let evidence = stdin_evidence_with_graph_and_cwd_reliability(
            &graph,
            "cd /var/tmp && xargs rm < items",
            1,
            "/tmp/project",
            true,
        );

        assert!(!evidence.complete);
        assert!(evidence.known_fragments.is_empty());
    }

    #[test]
    fn relative_redirected_file_is_unknown_when_inherited_cwd_is_unreliable() {
        let graph = graph_with_known_items_file("/tmp/project/items");
        let evidence = stdin_evidence_with_graph_and_cwd_reliability(
            &graph,
            "xargs rm < items",
            0,
            "/tmp/project",
            false,
        );

        assert!(!evidence.complete);
        assert!(evidence.known_fragments.is_empty());
    }

    #[test]
    fn relative_cat_file_is_unknown_after_directory_transition() {
        let graph = graph_with_known_items_file("/tmp/project/items");
        let evidence = stdin_evidence_with_graph_and_cwd_reliability(
            &graph,
            "cd /var/tmp && cat items | xargs rm",
            2,
            "/tmp/project",
            true,
        );

        assert!(!evidence.complete);
        assert!(evidence.known_fragments.is_empty());
    }

    #[test]
    fn relative_file_inside_process_substitution_is_unknown_after_directory_transition() {
        let graph = graph_with_known_items_file("/tmp/project/items");
        let evidence = stdin_evidence_with_graph_and_cwd_reliability(
            &graph,
            "cd /var/tmp && cat <(cat items) | xargs rm",
            2,
            "/tmp/project",
            true,
        );

        assert!(!evidence.complete);
        assert!(evidence.known_fragments.is_empty());
    }

    #[test]
    fn absolute_file_and_literal_printf_remain_exact_with_unreliable_cwd() {
        let graph = graph_with_known_items_file("/tmp/project/items");
        let absolute = stdin_evidence_with_graph_and_cwd_reliability(
            &graph,
            "cd /var/tmp && xargs rm < /tmp/project/items",
            1,
            "/tmp/project",
            true,
        );
        assert!(absolute.complete);
        assert_eq!(absolute.known_fragments.concat(), "safe\n");

        let literal = stdin_evidence_for_with_cwd_reliability("printf 'safe\\n' | xargs", 1, false);
        assert!(literal.complete);
        assert_eq!(literal.known_fragments.concat(), "safe\n");

        let process_substitution =
            stdin_evidence_for_with_cwd_reliability("cat <(printf 'safe\\n') | xargs", 1, false);
        assert!(process_substitution.complete);
        assert_eq!(process_substitution.known_fragments.concat(), "safe\n");
    }

    #[test]
    fn mixed_known_and_unknown_expansions_are_not_complete() {
        let bindings = SessionBindings::new().with_exact_scalar("KNOWN", "value");
        let evidence = stdin_evidence_for_with_bindings(
            "printf '%s' \"$KNOWN/$UNKNOWN\" | xargs",
            1,
            &bindings,
        );

        assert!(!evidence.complete);
    }

    #[test]
    fn stdin_evidence_explicit_redirection_overrides_pipeline_input() {
        let evidence = stdin_evidence_for("printf pipeline | cat <<<'redirect'", 1);

        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "redirect\n");
    }

    #[test]
    fn producer_stdout_redirection_prevents_claiming_pipeline_bytes() {
        let evidence = stdin_evidence_for("printf payload > /tmp/output | xargs", 1);

        assert!(!evidence.complete);
        assert!(evidence.known_fragments.is_empty());
    }

    #[test]
    fn cat_stdin_redirection_can_still_produce_known_pipeline_bytes() {
        let evidence = stdin_evidence_for("cat <<<'payload' | xargs", 1);

        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "payload\n");
    }

    #[test]
    fn cat_process_substitutions_keep_known_fragments_when_an_input_is_unknown() {
        let evidence = stdin_evidence_for("cat <(printf known) <(unknown-command) | xargs", 1);

        assert!(!evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "known");
    }

    #[test]
    fn cat_options_do_not_claim_exact_static_output() {
        let evidence = stdin_evidence_for("cat -n <(printf known) | xargs", 1);

        assert!(!evidence.complete);
    }

    #[test]
    fn process_substitution_pipeline_traces_only_the_final_stage_output() {
        let evidence = stdin_evidence_for("cat <(printf known | cat) | xargs", 1);

        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "known");
        for command in [
            "cat <(printf known | unknown-command) | xargs",
            "cat <(printf known | cat -n) | xargs",
            "cat <(printf known > /tmp/out | cat) | xargs",
            "cat <(printf known & printf other) | xargs",
            "cat <(bash -c 'printf known & printf other') | xargs",
        ] {
            assert!(!stdin_evidence_for(command, 1).complete, "{command}");
        }
    }

    #[test]
    fn shell_positional_metacharacters_remain_argv_data() {
        let evidence =
            stdin_evidence_for("bash -c 'printf \"%s\" \"$1\"' _ 'semi;$data' | xargs", 1);

        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "semi;$data");
    }

    #[test]
    fn shell_unknown_trailing_argv_is_not_static() {
        let evidence =
            stdin_evidence_for("bash -c 'printf \"%s\" \"$1\"' _ \"$UNKNOWN\" | xargs", 1);

        assert!(!evidence.complete);
    }

    #[test]
    fn static_input_preserves_literal_semicolon_and_dollar_data() {
        let evidence = stdin_evidence_for("printf '%s\\n' 'semi;$data' | xargs", 1);

        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "semi;$data\n");
    }

    #[test]
    fn static_printf_payload_renders_string_format_with_literal_escape() {
        let args = vec!["/".to_string()];

        assert_eq!(
            render_static_printf_payload("%s\\n", &args),
            Some("/\n".to_string())
        );
    }

    #[test]
    fn printf_preserves_option_shaped_data_after_the_format() {
        for source in [
            r"printf '%s\0' --checkpoint=1 '--checkpoint-action=exec=rm /opt/shared/file' -- -v | xargs -0",
            r"printf -- '%s\0' --checkpoint=1 '--checkpoint-action=exec=rm /opt/shared/file' -- -v | xargs -0",
        ] {
            let evidence = stdin_evidence_for(source, 1);
            assert!(evidence.complete, "{source}: {evidence:?}");
            assert_eq!(
                evidence.known_fragments.concat(),
                "--checkpoint=1\0--checkpoint-action=exec=rm /opt/shared/file\0--\0-v\0"
            );
        }
        let evidence = stdin_evidence_for(r"printf -- '-%s' value | xargs", 1);
        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "-value");
    }

    #[test]
    fn printf_does_not_claim_exact_stdout_for_unknown_width_or_output_options() {
        for source in [
            "printf -v output '%s' data | xargs",
            "printf '%s' *.txt | xargs",
            "printf '%s' $UNKNOWN | xargs",
            "printf '%s' \"$@\" | xargs",
            "printf '%d' 1 | xargs",
        ] {
            assert!(!stdin_evidence_for(source, 1).complete, "{source}");
        }
    }

    #[test]
    fn echo_requires_exact_shell_fields_and_preserves_quoted_glob_bytes() {
        for source in [
            "echo ./fs*/* | xargs",
            "echo ?.txt | xargs",
            "echo [ab].txt | xargs",
            "echo $UNKNOWN | xargs",
            "echo \"$@\" | xargs",
        ] {
            assert!(!stdin_evidence_for(source, 1).complete, "{source}");
        }
        for (source, output) in [
            ("echo './fs*/*' | xargs", "./fs*/*\n"),
            ("echo ./fs\\*/\\* | xargs", "./fs*/*\n"),
            ("echo -e -E 'a\\nb' | xargs", "a\\nb\n"),
        ] {
            let evidence = stdin_evidence_for(source, 1);
            assert!(evidence.complete, "{source}");
            assert_eq!(evidence.known_fragments.concat(), output);
        }
        let bindings = SessionBindings::new().with_exact_scalar("VALUE", "one two");
        assert!(!stdin_evidence_for_with_bindings("echo $VALUE | xargs", 1, &bindings).complete);
        let evidence = stdin_evidence_for_with_bindings("echo \"$VALUE\" | xargs", 1, &bindings);
        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "one two\n");
    }

    #[test]
    fn echo_byte_proof_matches_bash_builtin_option_and_newline_boundaries() {
        for source in [
            "echo",
            "echo -n",
            "echo '--' -n",
            "echo data -n",
            "echo '-n' data",
            "echo -e -E 'a\\nb'",
            "echo -ne 'a\\cb'",
            "echo -neE 'a\\nb'",
            "echo './fs*/*'",
            "echo ./fs\\*/\\*",
        ] {
            let actual = std::process::Command::new("bash")
                .args(["--noprofile", "--norc", "-c", source])
                .env_clear()
                .output()
                .unwrap();
            assert!(actual.status.success());
            let evidence = stdin_evidence_for(&format!("{source} | xargs"), 1);
            assert!(evidence.complete, "{source}");
            assert_eq!(
                evidence.known_fragments.concat().as_bytes(),
                actual.stdout,
                "{source}"
            );
        }
    }

    #[test]
    fn printf_reuses_scalar_field_materialization_instead_of_quote_only_checks() {
        let bindings = SessionBindings::new().with_exact_scalar("VALUE", "--flag=value");
        let evidence = stdin_evidence_for_with_bindings("printf '%s' $VALUE | xargs", 1, &bindings);
        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "--flag=value");
        let bindings = SessionBindings::new().with_exact_scalar("VALUE", "one two");
        assert!(
            !stdin_evidence_for_with_bindings("printf '%s' $VALUE | xargs", 1, &bindings).complete
        );
        let evidence =
            stdin_evidence_for_with_bindings("printf '%s' \"$VALUE\" | xargs", 1, &bindings);
        assert!(evidence.complete);
        assert_eq!(evidence.known_fragments.concat(), "one two");
    }

    #[test]
    fn static_printf_payload_reuses_format_until_arguments_are_consumed() {
        let args = vec!["one".to_string(), "two".to_string()];

        assert_eq!(
            render_static_printf_payload("%s\\n", &args),
            Some("one\ntwo\n".to_string())
        );
    }

    #[test]
    fn static_printf_payload_keeps_literal_only_format_compatible() {
        assert_eq!(
            render_static_printf_payload("/\\n", &[]),
            Some("/\n".to_string())
        );
    }

    #[test]
    fn static_printf_payload_retains_literal_format_control_escape() {
        let args = vec!["/".to_string(), "ignored".to_string()];

        assert_eq!(
            render_static_printf_payload("%s\\c%s", &args),
            Some("/\\cignored".to_string())
        );
    }

    #[test]
    fn static_printf_payload_stops_at_escaped_string_control_escape() {
        let args = vec!["/\\c".to_string(), "ignored".to_string()];

        assert_eq!(
            render_static_printf_payload("%b%s", &args),
            Some("/".to_string())
        );
    }

    #[test]
    fn static_printf_payload_declines_complex_formats() {
        let args = vec!["/".to_string()];

        assert_eq!(render_static_printf_payload("%10s\\n", &args), None);
        assert_eq!(render_static_printf_payload("%d\\n", &args), None);
    }

    #[test]
    fn base64_decoder_decodes_standard_payload() {
        assert_eq!(
            decode_base64_standard_to_utf8("ZWNobyBtYXRlcmlhbGl6ZWQK", false),
            Some("echo materialized\n".to_string())
        );
    }

    #[test]
    fn base64_decoder_ignores_whitespace_but_rejects_garbage_by_default() {
        assert_eq!(
            decode_base64_standard_to_utf8("Z W N o\nb w ==", false),
            Some("echo".to_string())
        );
        assert_eq!(decode_base64_standard_to_utf8("ZWNobw==!!", false), None);
        assert_eq!(
            decode_base64_standard_to_utf8("ZWNobw==!!", true),
            Some("echo".to_string())
        );
    }

    #[test]
    fn shell_output_keeps_positional_arguments_as_data() {
        for (command, expected) in [
            (r#"sh -c 'printf %s "$1"' _ 'a;b'"#, "a;b"),
            (r#"sh -c 'printf %s "$2"' _ ignored 'a b'"#, "a b"),
            (
                r#"sh -c 'printf %s "${1}"' _ '$(unknown-command)'"#,
                "$(unknown-command)",
            ),
        ] {
            assert_eq!(
                shell_output_for(command).complete_text().as_deref(),
                Some(expected),
                "{command}",
            );
        }
    }
}
