//! Record routing and symbolic domains follow selected Profile contracts.
use caushell_parse::{AssignmentValueFact, CommandFact, ParsedCommandArtifact, RedirectionKind};
use caushell_profile::{
    BoundArgumentMaterialization, BoundValue, InvocationRuntimeContext, ProfileRegistry,
    ResolveInvocationArtifactResult, ResolvedInvocationArtifact, SemanticValueRef,
    SemanticValueResolution, SessionBindings, StdoutRecordProjection, StreamRecordSeparator,
    StreamRecordTransform, resolve_invocation_artifact_with_bindings,
};
use caushell_types::{RuntimeArgumentDomain, ShellKind};

use super::{
    EffectiveStdinSource, collect_pipeline_groups, effective_stdin_source,
    redirection_parent_command_index, redirection_targets_stdin_payload,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathRecords {
    pub regular_files_only: bool,
    pub domain: RuntimeArgumentDomain,
    pub separator: StreamRecordSeparator,
}

pub(super) fn captured_path_assignment(
    value: &AssignmentValueFact,
    bindings: &SessionBindings,
    registry: &ProfileRegistry,
    shell: ShellKind,
) -> Option<RuntimeArgumentDomain> {
    if !matches!(shell, ShellKind::Bash | ShellKind::Sh)
        || matches!(value.node_kind.as_str(), "raw_string" | "ansi_c_string")
    {
        return None;
    }
    let [capture] = value.command_substitutions.as_slice() else {
        return None;
    };
    if value.text != capture.text {
        return None;
    }
    let parsed = caushell_parse::parse_command(&capture.body_text, shell).ok()?;
    let producer = super::substitution_shape::plain_single_producer(&parsed)?;
    let name = producer.command_name.as_deref()?;
    if !super::substitution_shape::literal_builtin_stream_tool(
        registry,
        producer,
        bindings,
        &Default::default(),
        name,
    ) {
        return None;
    }
    let ResolveInvocationArtifactResult::Resolved(resolved) =
        resolve_invocation_artifact_with_bindings(
            registry,
            producer,
            InvocationRuntimeContext::default().with_shell_kind(shell),
            bindings,
        )
    else {
        return None;
    };
    resolved
        .native_stdout_record_plan()?
        .ok()?
        .line_capture_path_domain()
}

/// Resolve only the effective, immediately connected upstream chain. A byte
/// transform is NOT a path-preserving transform. Forwarding requires an
/// explicit contract and cannot cross an input override or mixed stderr.
pub(crate) fn stdin_path_records(
    parsed: &ParsedCommandArtifact,
    consumer: usize,
    _cwd: &str,
    home: Option<&str>,
    max_hops: usize,
    mut resolve: impl FnMut(usize) -> Option<ResolvedInvocationArtifact>,
) -> Option<PathRecords> {
    if max_hops == 0 || effective_stdin_source(parsed, consumer) != EffectiveStdinSource::Inherited
    {
        return None;
    }
    let group = collect_pipeline_groups(parsed)
        .into_iter()
        .find(|g| g.commands.iter().any(|c| c.command_index == consumer))?;
    let mut position = group
        .commands
        .iter()
        .position(|c| c.command_index == consumer)?;
    let mut transforms = Vec::new();
    for _ in 0..max_hops {
        let upstream_position = position.checked_sub(1)?;
        let upstream = &group.commands[upstream_position];
        let downstream = &group.commands[position];
        // `|&` includes stderr after explicit redirects have been applied.
        let between = parsed
            .raw_command
            .get(upstream.command.span.end_byte..downstream.command.span.start_byte)?;
        if between.contains("|&") || !stdout_route_is_plain(parsed, upstream.command_index) {
            return None;
        }
        let mut resolved = resolve(upstream.command_index)?;
        if downstream.command_index == consumer
            && let Some((root, true)) = resolved.find_name_glob_record_root()
        {
            return Some(PathRecords {
                regular_files_only: false,
                domain: RuntimeArgumentDomain::PathSet {
                    roots: vec![root.to_owned()],
                    may_escape: false,
                    basename_suffix: None,
                    no_adjacent_slashes: false,
                    dot_relative_components: false,
                    execdir_leaf: false,
                },
                separator: StreamRecordSeparator::Nul,
            });
        }
        // The producer's request home is a positive shell-expansion fact.
        // Materialize only a literal leading tilde with a fully static suffix
        // in this owned proof projection. Do not weaken the stream gate for
        // other dynamic words or assert that filesystem objects exist.
        for (arg, resolution) in resolved
            .materialized_projection
            .invocation
            .args
            .iter_mut()
            .zip(&mut resolved.materialized_projection.arg_resolutions)
        {
            if arg.runtime_data
                || arg.implicit_input_source.is_some()
                || arg.quoted
                || !(arg.text == "~" || arg.text.starts_with("~/"))
            {
                continue;
            }
            let mut suffix = arg.clone();
            // The prefix proof describes the original whole argv word, not
            // this temporary substring used to certify a static suffix.
            suffix.lexical_field_prefix = None;
            suffix.text = arg.text.strip_prefix("~/").unwrap_or("").to_string();
            let shape = caushell_profile::argument_structure(&suffix);
            let Some(value) = shape.exact_value() else {
                continue;
            };
            let spelling = if arg.text == "~" {
                "~".to_string()
            } else {
                format!("~/{value}")
            };
            if let Some(value) = crate::path::expand_home_path_spelling(&spelling, home) {
                arg.text = value;
                arg.runtime_data = true;
                *resolution = caushell_profile::ValueMaterialization::Static;
            }
        }
        let records = resolved.proven_stdout_records()?;
        match &records.projection {
            StdoutRecordProjection::Paths {
                roots_slot,
                default_root,
                escape_modifiers,
                ..
            }
            | StdoutRecordProjection::FormattedPaths {
                roots_slot,
                default_root,
                escape_modifiers,
                ..
            } => {
                let mut roots = Vec::new();
                for parameter in resolved
                    .bound
                    .bound_parameters
                    .iter()
                    .filter(|p| p.name == *roots_slot)
                {
                    // An explicitly provided but inapplicable root is not
                    // evidence that the tool falls back to its default root.
                    let mut count = 0;
                    for value in parameter.semantic_values() {
                        count += 1;
                        let (decoded, tilde_expanded) = match value {
                            SemanticValueRef::Projected { value, .. } => {
                                let SemanticValueResolution::Known(text) = &value.resolution else {
                                    return None;
                                };
                                (text.clone(), false)
                            }
                            SemanticValueRef::Original(value) => {
                                let BoundValue::Argument {
                                    text,
                                    quoted,
                                    node_kind,
                                    materialization,
                                    ..
                                } = value
                                else {
                                    return None;
                                };
                                let data = !matches!(
                                    materialization,
                                    BoundArgumentMaterialization::Literal
                                );
                                let literal_home =
                                    !data && !quoted && (text == "~" || text.starts_with("~/"));
                                let decoded = if literal_home {
                                    // Decode the static suffix before expanding home.
                                    // The ordinary literal decoder rightly rejects an
                                    // unexpanded leading tilde, so it cannot precede
                                    // the producer-shell home expansion here.
                                    let spelling = if text == "~" {
                                        "~".to_string()
                                    } else {
                                        let suffix = caushell_parse::decode_static_shell_argument(
                                            &text[2..],
                                            false,
                                            node_kind,
                                        )?;
                                        format!("~/{suffix}")
                                    };
                                    crate::path::expand_home_path_spelling(&spelling, home)?
                                } else if data {
                                    text.clone()
                                } else {
                                    caushell_parse::decode_static_shell_argument(
                                        text, *quoted, node_kind,
                                    )?
                                };
                                (decoded, false)
                            }
                        };
                        // Keep relative argv roots relative: it is the consumer's
                        // cwd that interprets the paths emitted by the producer.
                        // Tilde expansion belongs to the producer's shell only.
                        let root = if tilde_expanded {
                            crate::path::expand_home_path_spelling(&decoded, home)?
                        } else {
                            decoded.clone()
                        };
                        if decoded.is_empty() {
                            return None;
                        }
                        if !roots.contains(&root) {
                            roots.push(root);
                        }
                    }
                    if count == 0 && !parameter.values.is_empty() {
                        return None;
                    }
                }
                if roots.is_empty() {
                    let root = default_root.as_ref()?;
                    roots.push(root.clone());
                }
                if !transforms.is_empty() {
                    let [root] = roots.as_slice() else { return None };
                    if !RuntimeArgumentDomain::is_shallow_path_column_root(root)
                        || !resolved.shallow_size_path_records(&roots)
                    {
                        return None;
                    }
                    // Sorting does not change the field layout. NUL can be
                    // restored without recovering the byte content of a tail
                    // fragment. Only one field projection is valid for this
                    // producer; a second projection would split path bytes.
                    let mut projected = false;
                    for transform in transforms.into_iter().rev() {
                        match transform {
                            StreamRecordTransform::ReorderNul => {}
                            StreamRecordTransform::AfterFirstTabNul if !projected => projected = true,
                            StreamRecordTransform::AfterFirstTabNul => return None,
                        }
                    }
                    return projected.then(|| PathRecords {
                        regular_files_only: false,
                        domain: RuntimeArgumentDomain::ShallowPathColumn { root: root.clone() },
                        separator: StreamRecordSeparator::Nul,
                    });
                }
                let separator = match &records.projection {
                    StdoutRecordProjection::Paths { separator, .. } => *separator,
                    StdoutRecordProjection::FormattedPaths { .. } => {
                        roots = resolved.formatted_stdout_path_roots(&roots)?;
                        StreamRecordSeparator::Nul
                    }
                    StdoutRecordProjection::Stdin | StdoutRecordProjection::StdinTransform { .. } => unreachable!(),
                };
                let regular_files_only = matches!(&records.projection, StdoutRecordProjection::Paths { .. })
                    && resolved.native_stdout_record_plan().is_some_and(|result| {
                        result.is_ok_and(|plan| plan.outputs_only_regular_files())
                    });
                return Some(PathRecords {
                    regular_files_only,
                    domain: RuntimeArgumentDomain::PathSet {
                        roots,
                        may_escape: escape_modifiers
                            .iter()
                            .any(|m| resolved.bound.applied_modifiers.contains(m)),
                        basename_suffix: None,
                        no_adjacent_slashes: false,
                        dot_relative_components: false,
                        execdir_leaf: false,
                    },
                    separator,
                });
            }
            StdoutRecordProjection::Stdin | StdoutRecordProjection::StdinTransform { .. } => {
                if effective_stdin_source(parsed, upstream.command_index)
                    != EffectiveStdinSource::Inherited
                {
                    return None;
                }
                if let StdoutRecordProjection::StdinTransform { transform } = records.projection {
                    transforms.push(transform);
                }
                position = upstream_position;
            }
        }
    }
    None
}

pub(crate) fn stdout_route_is_plain(parsed: &ParsedCommandArtifact, index: usize) -> bool {
    parsed
        .redirections
        .iter()
        .filter(|r| redirection_parent_command_index(parsed, r) == Some(index))
        .all(|r| {
            redirection_targets_stdin_payload(r)
                || (r.file_descriptor.as_deref() == Some("2")
                    && r.kind == RedirectionKind::File
                    && !r
                        .target
                        .as_ref()
                        .is_some_and(|t| t.node_kind == "process_substitution")
                    && matches!(r.operator.as_deref(), Some(">" | ">>" | ">|")))
        })
}

/// Prove that fd 1 at a direct pipeline stage is a pipe. A redirect to an
/// arbitrary path or inherited descriptor could point to a terminal.
pub(crate) fn stdout_is_direct_pipeline(
    parsed: &ParsedCommandArtifact,
    index: usize,
    command: &CommandFact,
) -> bool {
    super::io_target::has_local_descriptor_scope(parsed, index, command)
        && super::io_target::has_stdout_pipeline(command)
        && stdout_route_is_plain(parsed, index)
}

pub(crate) fn stdin_observed_records(
    parsed: &ParsedCommandArtifact,
    consumer: usize,
    max_hops: usize,
    mut resolve: impl FnMut(usize) -> Option<ResolvedInvocationArtifact>,
    mut observed: impl FnMut(usize) -> Option<caushell_types::StdoutRecordsEvidence>,
) -> Option<(caushell_types::StdoutRecordsEvidence, Vec<usize>)> {
    if effective_stdin_source(parsed, consumer) != EffectiveStdinSource::Inherited {
        return None;
    }
    let group = collect_pipeline_groups(parsed)
        .into_iter()
        .find(|g| g.commands.iter().any(|c| c.command_index == consumer))?;
    let mut position = group
        .commands
        .iter()
        .position(|c| c.command_index == consumer)?;
    let mut forwarded = Vec::new();
    for _ in 0..max_hops.min(64) {
        let previous = position.checked_sub(1)?;
        let upstream = &group.commands[previous];
        let downstream = &group.commands[position];
        let between = parsed
            .raw_command
            .get(upstream.command.span.end_byte..downstream.command.span.start_byte)?;
        if between.contains("|&") || !stdout_route_is_plain(parsed, upstream.command_index) {
            return None;
        }
        if parsed.redirections.iter().any(|r| {
            redirection_parent_command_index(parsed, r) == Some(upstream.command_index)
                && !redirection_targets_stdin_payload(r)
        }) {
            return None;
        }
        if let Some(output) = observed(upstream.command_index) {
            forwarded.reverse();
            return Some((output, forwarded));
        }
        let resolved = resolve(upstream.command_index)?;
        if !matches!(
            resolved.proven_stdout_records()?.projection,
            StdoutRecordProjection::Stdin
        ) || effective_stdin_source(parsed, upstream.command_index)
            != EffectiveStdinSource::Inherited
        {
            return None;
        }
        forwarded.push(upstream.command_index);
        position = previous;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use caushell_parse::parse_command;
    use caushell_profile::{
        InvocationRuntimeContext, ProfileRegistry, ResolveInvocationArtifactResult,
        SessionBindings, load_command_profile_from_str, resolve_invocation_artifact_with_bindings,
    };
    use caushell_types::ShellKind;

    fn registry() -> ProfileRegistry {
        let producer = "dsl_version: caushell.profile/v1alpha1\nkind: command_profile\nidentity: {canonical_name: arbitrary_paths}\nforms:\n  - id: paths\n    parameters:\n      - name: roots\n        semantic: {kind: path, role: read}\n        binding: {kind: remaining_positionals}\n        cardinality: optional_many\n    stream_contract: {stdin_mode: ignored, stdout_mode: path_list, stderr_mode: opaque}\n    stdout_records:\n      projection: {kind: paths, roots_slot: roots, default_root: '.', separator: nul}\n";
        let forward = "dsl_version: caushell.profile/v1alpha1\nkind: command_profile\nidentity: {canonical_name: arbitrary_forward}\nforms:\n  - id: forward\n    stream_contract: {stdin_mode: data_required, stdout_mode: data, stderr_mode: opaque}\n    stdout_records: {projection: {kind: stdin}}\n";
        ProfileRegistry::from_profiles(vec![
            load_command_profile_from_str(producer).unwrap(),
            load_command_profile_from_str(forward).unwrap(),
        ])
        .unwrap()
    }

    fn proof(command: &str, max_hops: usize) -> Option<PathRecords> {
        let registry = registry();
        let parsed = parse_command(command, ShellKind::Bash).unwrap();
        stdin_path_records(
            &parsed,
            parsed.commands.len() - 1,
            "/tmp/project",
            Some("/home/alice"),
            max_hops,
            |i| match resolve_invocation_artifact_with_bindings(
                &registry,
                &parsed.commands[i],
                InvocationRuntimeContext::new(),
                &SessionBindings::new(),
            ) {
                ResolveInvocationArtifactResult::Resolved(r) => Some(r),
                _ => None,
            },
        )
    }

    #[test]
    fn arbitrary_producer_and_forwarder_preserve_domain_without_known_bytes() {
        for command in [
            "arbitrary_paths ./src /opt/shared | consumer",
            "arbitrary_paths ./src /opt/shared | arbitrary_forward | consumer",
        ] {
            assert_eq!(
                proof(command, 8),
                Some(PathRecords {
                    regular_files_only: false,
                    separator: StreamRecordSeparator::Nul,
                    domain: RuntimeArgumentDomain::PathSet {
                        roots: vec!["./src".into(), "/opt/shared".into()],
                        may_escape: false,
                        basename_suffix: None,
                        no_adjacent_slashes: false,
                        dot_relative_components: false,
                        execdir_leaf: false,
                    }
                })
            );
        }
        assert_eq!(
            proof("arbitrary_paths | consumer", 8).unwrap().domain,
            RuntimeArgumentDomain::PathSet {
                roots: vec![".".into()],
                may_escape: false,
                basename_suffix: None,
                no_adjacent_slashes: false,
                dot_relative_components: false,
                execdir_leaf: false,
            }
        );
    }

    #[test]
    fn producer_home_expansion_preserves_native_path_spelling_without_runtime_lookup() {
        let record = proof("arbitrary_paths ~/Library | consumer", 8).unwrap();
        assert_eq!(
            record.domain,
            RuntimeArgumentDomain::PathSet {
                roots: vec!["/home/alice/Library".into()],
                may_escape: false,
                basename_suffix: None,
                no_adjacent_slashes: false,
                dot_relative_components: false,
                execdir_leaf: false,
            }
        );
        let record = proof("arbitrary_paths '~/Library' | consumer", 8).unwrap();
        assert_eq!(
            record.domain,
            RuntimeArgumentDomain::PathSet {
                roots: vec!["~/Library".into()],
                may_escape: false,
                basename_suffix: None,
                no_adjacent_slashes: false,
                dot_relative_components: false,
                execdir_leaf: false,
            }
        );
        assert!(proof("arbitrary_paths ~/$UNKNOWN | consumer", 8).is_none());
    }

    #[test]
    fn overrides_mixing_undeclared_transforms_and_budget_exhaustion_have_no_proof() {
        for command in [
            "arbitrary_paths | consumer <list",
            "arbitrary_paths | arbitrary_forward <list | consumer",
            "arbitrary_paths 2>&1 | consumer",
            "arbitrary_paths |& consumer",
            "arbitrary_paths >output | consumer",
            "arbitrary_paths | undeclared | consumer",
            "arbitrary_paths \"$root\" | consumer",
        ] {
            assert_eq!(proof(command, 8), None, "{command}");
        }
        assert_eq!(
            proof("arbitrary_paths | arbitrary_forward | consumer", 1),
            None
        );
        assert_eq!(proof("arbitrary_paths | consumer", 0), None);
    }

    #[test]
    fn path_roots_use_semantic_projection_not_raw_option_spelling() {
        let source = "dsl_version: caushell.profile/v1alpha1\nkind: command_profile\nidentity: {canonical_name: projected_paths}\nforms:\n  - id: paths\n    parameters:\n      - name: roots\n        semantic: {kind: path, role: read}\n        binding: {kind: remaining_positionals}\n        cardinality: optional_many\n        value_projection: {kind: key_value, separator: '=', key: root}\n    stream_contract: {stdin_mode: ignored, stdout_mode: path_list, stderr_mode: opaque}\n    stdout_records:\n      projection: {kind: paths, roots_slot: roots, default_root: '.', separator: nul}\n";
        let registry =
            ProfileRegistry::from_profiles(vec![load_command_profile_from_str(source).unwrap()])
                .unwrap();
        for (command, expected) in [
            (
                "projected_paths root=/opt/shared | consumer",
                Some(vec!["/opt/shared".into()]),
            ),
            ("projected_paths other=/opt/shared | consumer", None),
        ] {
            let parsed = parse_command(command, ShellKind::Bash).unwrap();
            let result = stdin_path_records(&parsed, 1, "/tmp/project", None, 8, |i| {
                match resolve_invocation_artifact_with_bindings(
                    &registry,
                    &parsed.commands[i],
                    InvocationRuntimeContext::new(),
                    &SessionBindings::new(),
                ) {
                    ResolveInvocationArtifactResult::Resolved(r) => Some(r),
                    _ => None,
                }
            });
            assert_eq!(
                result.map(|r| match r.domain {
                    RuntimeArgumentDomain::PathSet { roots, .. } => roots,
                    _ => panic!(),
                }),
                expected,
                "{command}"
            );
        }
    }
}
