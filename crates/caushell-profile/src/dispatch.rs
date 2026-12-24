use caushell_parse::{CommandFact, CommandToken, CommandTokenKind, SourceSpan};

use crate::{
    ArgumentBindingSource, BoundArgumentMaterialization, BoundInvocation, BoundParameter,
    BoundValue, EffectKind, EffectTarget, SlotName,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchArgument {
    pub slot: SlotName,
    pub text: String,
    pub implicit_input_source: Option<caushell_types::ImplicitInputSource>,
    pub runtime_argument_domain: Option<caushell_types::RuntimeArgumentDomain>,
    pub runtime_data: bool,
    pub quoted: bool,
    pub node_kind: String,
    pub span: SourceSpan,
    pub binding_source: ArgumentBindingSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchWorkingDirectory {
    Inherit,
    Unknown,
    /// Relative roots are anchored to the parent's effective execution cwd,
    /// not the request-entry cwd. Roots retain their original argv spelling.
    ContainingDirectories {
        roots: Vec<String>,
        start_points_excluded: bool,
        may_escape: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchCommandCandidate {
    pub lookup_domain: crate::CommandLookupDomain,
    pub dispatch_index: usize,
    pub command: DispatchArgument,
    pub argv: Vec<DispatchArgument>,
    pub environment: Vec<DispatchArgument>,
    pub clear_environment: bool,
    pub unknown_environment: bool,
    pub unknown_environment_from: Vec<crate::EnvironmentValueSource>,
    pub unknown_environment_names: Vec<String>,
    pub generated_environment: Vec<(String, Option<caushell_types::RuntimeArgumentDomain>)>,
    pub unset_environment: Vec<DispatchArgument>,
    pub working_directory: DispatchWorkingDirectory,
    pub stdin_from_parent: bool,
    pub stdin_from_tool: bool,
    pub stdout_to_parent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedDispatchCommand {
    pub lookup_domain: crate::CommandLookupDomain,
    pub dispatch_index: usize,
    pub command_slot: SlotName,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DispatchCommandProjection {
    pub resolved: Vec<DispatchCommandCandidate>,
    pub unresolved: Vec<UnresolvedDispatchCommand>,
}

impl DispatchCommandCandidate {
    pub fn to_command_fact(&self) -> CommandFact {
        let mut dashdash_seen = false;
        let tokens = self
            .argv
            .iter()
            .map(|argument| {
                let kind = command_token_kind(&argument.text, &mut dashdash_seen);

                CommandToken {
                    text: argument.text.clone(),
                    implicit_input_source: argument.implicit_input_source,
                    runtime_argument_domain: argument.runtime_argument_domain.clone(),
                    runtime_data: argument.runtime_data,
                    kind,
                    quoted: argument.quoted,
                    node_kind: argument.node_kind.clone(),
                    span: argument.span.clone(),
                    command_substitutions: Vec::new(),
                }
            })
            .collect();

        CommandFact {
            command_name: Some(self.command.text.clone()),
            command_name_runtime_data: self.command.runtime_data,
            text: self.render_text(),
            prefix_assignments: Vec::new(),
            tokens,
            in_pipeline: false,
            foreground_pipeline: false,
            pipeline_position: None,
            pipeline_span: None,
            terminator: None,
            guarded: false,
            conditional_execution: false,
            shell_scope_span: None,
            subshell_span: None,
            control_flow_span: None,
            outer_loop_end: None,
            top_level_span: span_covering_dispatch(self),
            span: span_covering_dispatch(self),
        }
    }

    pub fn render_text(&self) -> String {
        std::iter::once(self.command.text.as_str())
            .chain(
                self.argv
                    .iter()
                    .filter(|argument| argument.implicit_input_source.is_none())
                    .map(|argument| argument.text.as_str()),
            )
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub fn collect_dispatch_command_candidates(
    invocation: &BoundInvocation,
) -> Vec<DispatchCommandCandidate> {
    collect_dispatch_command_projection(invocation).resolved
}

pub fn collect_dispatch_command_projection(
    invocation: &BoundInvocation,
) -> DispatchCommandProjection {
    let mut resolved = Vec::new();
    let mut unresolved = Vec::new();
    let mut dispatch_index = 0usize;

    for effect in &invocation.effects {
        if effect.kind != EffectKind::DispatchCommand {
            continue;
        }

        let EffectTarget::Dispatch(target) = &effect.target else {
            continue;
        };

        let encoded_source = match &target.command {
            crate::DispatchCommandSource::WhitespaceArgv(slot) => Some((slot, None, false)),
            crate::DispatchCommandSource::CommandString {
                slot,
                syntax,
                join_arguments,
            } => Some((slot, Some(*syntax), *join_arguments)),
            _ => None,
        };
        if let Some((slot, syntax, join_arguments)) = encoded_source {
            // Each entry has a distinct identity, including unresolved entries.
            if let Some(parameter) = parameter_for_slot(invocation, slot) {
                let joined_value = if join_arguments {
                    let Some(value) = joined_command_argument(parameter) else {
                        unresolved.push(UnresolvedDispatchCommand {
                            lookup_domain: target.lookup_domain.clone(),
                            dispatch_index,
                            command_slot: slot.clone(),
                        });
                        dispatch_index += 1;
                        continue;
                    };
                    Some(value)
                } else {
                    None
                };
                for value in parameter
                    .semantic_values()
                    .take(if join_arguments { 0 } else { usize::MAX })
                    .chain(joined_value.iter().map(|(source, value)| {
                        crate::SemanticValueRef::Projected { source, value }
                    }))
                {
                    let index = dispatch_index;
                    dispatch_index += 1;
                    let resolution = match value {
                        crate::SemanticValueRef::Projected { value, .. } => {
                            Some(value.resolution.clone())
                        }
                        crate::SemanticValueRef::Original(source) => {
                            crate::project_value(&crate::ValueProjection::Identity, source)
                        }
                    };
                    let Some(crate::SemanticValueResolution::Known(text)) = resolution else {
                        unresolved.push(UnresolvedDispatchCommand {
                            lookup_domain: target.lookup_domain.clone(),
                            dispatch_index: index,
                            command_slot: slot.clone(),
                        });
                        continue;
                    };
                    let projected = if let Some(syntax) = syntax {
                        crate::dispatch_string::project_command_string(&text, syntax)
                    } else {
                        let mut words = text.split_whitespace();
                        words
                            .next()
                            .map(|command| (command.into(), words.map(str::to_string).collect()))
                    };
                    let Some((executable, words)) = projected else {
                        unresolved.push(UnresolvedDispatchCommand {
                            lookup_domain: target.lookup_domain.clone(),
                            dispatch_index: index,
                            command_slot: slot.clone(),
                        });
                        continue;
                    };
                    let mut next_span = maximum_bound_source_span_end(invocation)
                        .saturating_add(1)
                        .saturating_add(index);
                    let source = argument_from_semantic_value(slot, value, &mut next_span);
                    let mut command = literal_dispatch_argument(&executable, &mut next_span);
                    command.slot = slot.clone();
                    // Keep original provenance in the parent slot; child argv
                    // needs distinct synthetic coordinates for span-based
                    // shell payload ownership (-c is not its own operand).
                    if syntax.is_some() {
                        command.binding_source = source.binding_source.clone();
                    }
                    let mut argv: Vec<_> = words
                        .iter()
                        .map(|word| {
                            let mut argument = literal_dispatch_argument(word, &mut next_span);
                            argument.slot = slot.clone();
                            if syntax.is_some() {
                                argument.binding_source = source.binding_source.clone();
                            }
                            argument
                        })
                        .collect();
                    argv.extend(
                        target
                            .argv_suffix
                            .iter()
                            .map(|word| literal_dispatch_argument(word, &mut next_span)),
                    );
                    resolved.push(DispatchCommandCandidate {
                        lookup_domain: target.lookup_domain.clone(),
                        dispatch_index: index,
                        command,
                        argv,
                        environment: arguments_for_slots(
                            invocation,
                            &target.environment,
                            &mut next_span,
                        )
                        .values,
                        clear_environment: target.clear_environment
                            || target
                                .clear_environment_when
                                .iter()
                                .any(|m| invocation.applied_modifiers.contains(m)),
                        unknown_environment: target.unknown_environment
                            || target
                                .unknown_environment_when
                                .iter()
                                .any(|m| invocation.applied_modifiers.contains(m)),
                        unknown_environment_from: target.unknown_environment_from.clone(),
                        unknown_environment_names: target.unknown_environment_names.clone(),
                        generated_environment: generated_environment(invocation, target),
                        unset_environment: environment_removals(invocation, target, &mut next_span),
                        working_directory: DispatchWorkingDirectory::Inherit,
                        stdin_from_parent: target.stdin_from_parent
                            || target
                                .stdin_from_parent_when
                                .iter()
                                .any(|m| invocation.applied_modifiers.contains(m)),
                        stdin_from_tool: target.stdin_from_tool,
                        stdout_to_parent: target.stdout_to_parent
                            || target
                                .stdout_to_parent_when
                                .iter()
                                .any(|m| invocation.applied_modifiers.contains(m)),
                    });
                }
            }
            continue;
        }

        let current_dispatch_index = dispatch_index;
        dispatch_index += 1;

        let mut next_synthetic_span_byte = maximum_bound_source_span_end(invocation)
            .saturating_add(1)
            .saturating_add(current_dispatch_index);
        let command = match &target.command {
            crate::DispatchCommandSource::Literal(command) => {
                literal_dispatch_argument(command, &mut next_synthetic_span_byte)
            }
            crate::DispatchCommandSource::Slot(slot) => {
                let Some(parameter) = parameter_for_slot(invocation, slot) else {
                    continue;
                };
                let Some(command) = single_argument_for_parameter(slot, parameter) else {
                    unresolved.push(UnresolvedDispatchCommand {
                        lookup_domain: target.lookup_domain.clone(),
                        dispatch_index: current_dispatch_index,
                        command_slot: slot.clone(),
                    });
                    continue;
                };
                command
            }
            crate::DispatchCommandSource::WhitespaceArgv(_)
            | crate::DispatchCommandSource::CommandString { .. } => unreachable!("handled above"),
        };
        let mut argv: Vec<_> = target
            .argv_prefix
            .iter()
            .map(|text| literal_dispatch_argument(text, &mut next_synthetic_span_byte))
            .collect();
        let projected_argv =
            arguments_for_slots(invocation, &target.argv, &mut next_synthetic_span_byte);
        // Retain the known child/effects, but do not treat unknown decoded argv
        // (including potential options) as a completely resolved invocation.
        if let Some(slot) = projected_argv.unresolved_slot {
            unresolved.push(UnresolvedDispatchCommand {
                lookup_domain: target.lookup_domain.clone(),
                dispatch_index: current_dispatch_index,
                command_slot: slot,
            });
        }
        argv.extend(projected_argv.values);
        argv.extend(
            target
                .argv_suffix
                .iter()
                .map(|text| literal_dispatch_argument(text, &mut next_synthetic_span_byte)),
        );

        resolved.push(DispatchCommandCandidate {
            lookup_domain: target.lookup_domain.clone(),
            dispatch_index: current_dispatch_index,
            command,
            argv,
            environment: arguments_for_slots(
                invocation,
                &target.environment,
                &mut next_synthetic_span_byte,
            )
            .values,
            working_directory: DispatchWorkingDirectory::Inherit,
            clear_environment: target.clear_environment
                || target
                    .clear_environment_when
                    .iter()
                    .any(|modifier| invocation.applied_modifiers.contains(modifier)),
            unknown_environment: target.unknown_environment
                || target
                    .unknown_environment_when
                    .iter()
                    .any(|modifier| invocation.applied_modifiers.contains(modifier)),
            unknown_environment_from: target.unknown_environment_from.clone(),
            unknown_environment_names: target.unknown_environment_names.clone(),
            generated_environment: generated_environment(invocation, target),
            unset_environment: environment_removals(
                invocation,
                target,
                &mut next_synthetic_span_byte,
            ),
            stdin_from_parent: target.stdin_from_parent
                || target
                    .stdin_from_parent_when
                    .iter()
                    .any(|m| invocation.applied_modifiers.contains(m)),
            stdin_from_tool: target.stdin_from_tool,
            stdout_to_parent: target.stdout_to_parent
                || target
                    .stdout_to_parent_when
                    .iter()
                    .any(|m| invocation.applied_modifiers.contains(m)),
        });
    }

    DispatchCommandProjection {
        resolved,
        unresolved,
    }
}

fn generated_environment(
    invocation: &BoundInvocation,
    target: &crate::DispatchTarget,
) -> Vec<(String, Option<caushell_types::RuntimeArgumentDomain>)> {
    // An absent optional slot uses its declared default. A present but unknown
    // slot must never fall back to that default or the caller's environment.
    fn scalar(invocation: &BoundInvocation, slot: &str, default: &str) -> Option<String> {
        let Some(parameter) = parameter_for_slot(invocation, &SlotName::new(slot)) else {
            return Some(default.into());
        };
        let Some(value) = parameter.semantic_values().last() else {
            return Some(default.into());
        };
        let resolution = match value {
            crate::SemanticValueRef::Projected { value, .. } => Some(value.resolution.clone()),
            crate::SemanticValueRef::Original(source) => {
                crate::project_value(&crate::ValueProjection::Identity, source)
            }
        }?;
        match resolution {
            crate::SemanticValueResolution::Known(value) => Some(value),
            _ => None,
        }
    }
    target
        .generated_environment
        .iter()
        .map(|entry| {
            let domain = match &entry.value {
                crate::GeneratedEnvironmentValue::AlphanumericFileName {
                    prefix_slot,
                    default_prefix,
                    suffix_slot,
                } => (|| {
                    let prefix = scalar(invocation, prefix_slot, default_prefix)?;
                    let suffix = match suffix_slot {
                        Some(slot) => scalar(invocation, slot, "")?,
                        None => String::new(),
                    };
                    if prefix.len() + suffix.len() > 4096
                        || prefix.contains('\0')
                        || suffix.contains(['/', '\0'])
                    {
                        return None;
                    }
                    Some(caushell_types::RuntimeArgumentDomain::GeneratedFileName {
                        prefix,
                        suffix,
                    })
                })(),
            };
            (entry.name.clone(), domain)
        })
        .collect()
}

fn environment_removals(
    invocation: &BoundInvocation,
    target: &crate::DispatchTarget,
    next_byte: &mut usize,
) -> Vec<DispatchArgument> {
    let mut removals = arguments_for_slots(invocation, &target.unset_environment, next_byte).values;
    for unset in &target.unset_environment_when {
        if invocation.applied_modifiers.contains(&unset.modifier) {
            removals.extend(
                unset
                    .names
                    .iter()
                    .map(|name| literal_dispatch_argument(name, next_byte)),
            );
        }
    }
    removals
}

fn literal_dispatch_argument(text: &str, next_byte: &mut usize) -> DispatchArgument {
    let start = *next_byte;
    *next_byte = start.saturating_add(text.len().max(1));
    DispatchArgument {
        slot: SlotName::new("profile_literal"),
        text: text.into(),
        implicit_input_source: None,
        runtime_argument_domain: None,
        runtime_data: true,
        quoted: true,
        node_kind: "profile_literal".into(),
        span: SourceSpan {
            start_byte: start,
            end_byte: *next_byte,
            start_row: 0,
            end_row: 0,
            start_column: start,
            end_column: *next_byte,
        },
        binding_source: ArgumentBindingSource::RemainingArg,
    }
}

fn single_argument_for_parameter(
    slot: &SlotName,
    parameter: &BoundParameter,
) -> Option<DispatchArgument> {
    let mut values = parameter.semantic_values();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    if let crate::SemanticValueRef::Projected { value, .. } = value {
        match &value.resolution {
            crate::SemanticValueResolution::Known(text) if !text.is_empty() => {}
            _ => return None,
        }
    }

    let argument = argument_from_semantic_value(slot, value, &mut 1);
    // exec argv[0] is one decoded word, never a shell expression to resolve
    // later in the child's environment.
    (argument.runtime_data && argument.implicit_input_source.is_none() && !argument.text.is_empty())
        .then_some(argument)
}

#[derive(Default)]
struct DispatchArguments {
    values: Vec<DispatchArgument>,
    unresolved_slot: Option<SlotName>,
}

fn arguments_for_slots(
    invocation: &BoundInvocation,
    slots: &[SlotName],
    next_synthetic_span_byte: &mut usize,
) -> DispatchArguments {
    let mut arguments = DispatchArguments::default();

    for slot in slots {
        let Some(parameter) = parameter_for_slot(invocation, slot) else {
            continue;
        };

        for value in parameter.semantic_values() {
            if arguments.unresolved_slot.is_none()
                && matches!(value, crate::SemanticValueRef::Projected {value, ..} if matches!(value.resolution, crate::SemanticValueResolution::Unknown(_)))
            {
                arguments.unresolved_slot = Some(slot.clone());
            }
            arguments.values.push(argument_from_semantic_value(
                slot,
                value,
                next_synthetic_span_byte,
            ));
        }
    }

    arguments
}

fn argument_from_semantic_value(
    slot: &SlotName,
    value: crate::SemanticValueRef<'_>,
    next_synthetic_span_byte: &mut usize,
) -> DispatchArgument {
    let (source, projected) = match value {
        crate::SemanticValueRef::Original(source) => (source, None),
        crate::SemanticValueRef::Projected { source, value } => (source, Some(&value.resolution)),
    };
    let text_override = projected.map(|resolution| match resolution {
        crate::SemanticValueResolution::Known(text) => text.as_str(),
        crate::SemanticValueResolution::Unknown(_) => "",
    });
    let mut argument =
        argument_from_bound_value(slot, source, next_synthetic_span_byte, text_override);
    match projected {
        None => {
            // Literal binding provenance does not imply undecoded shell source:
            // quoted/escaped words can already identify exact native argv.
            match crate::project_value(&crate::ValueProjection::Identity, source) {
                Some(crate::SemanticValueResolution::Known(text)) => {
                    argument.text = text;
                    argument.runtime_data = true;
                }
                Some(crate::SemanticValueResolution::Unknown(
                    crate::ProjectionUnknownReason::EmptyValue,
                )) if known_empty_argument(value) => {
                    argument.text.clear();
                    argument.runtime_data = true;
                }
                _ => {}
            }
        }
        Some(crate::SemanticValueResolution::Known(_)) => {
            argument.runtime_data = true;
            argument.implicit_input_source = None;
            argument.runtime_argument_domain = None;
        }
        Some(crate::SemanticValueResolution::Unknown(_)) => {
            argument.text.clear();
            argument.runtime_data = false;
            // The tool-decoded value is unknown; the source operand's text or
            // path domain is not a valid substitute for the projected value.
            argument
                .implicit_input_source
                .get_or_insert(caushell_types::ImplicitInputSource::DispatchOutput);
            argument.runtime_argument_domain =
                Some(caushell_types::RuntimeArgumentDomain::Unbounded);
        }
    }
    argument
}

fn parameter_for_slot<'a>(
    invocation: &'a BoundInvocation,
    slot: &SlotName,
) -> Option<&'a BoundParameter> {
    invocation
        .bound_parameters
        .iter()
        .find(|parameter| parameter.name == *slot)
}

/// A declared tool concatenation consumes the entire argv region atomically.
/// Unknown fields cannot be skipped or replaced by their shell source spelling.
fn joined_command_argument(
    parameter: &BoundParameter,
) -> Option<(BoundValue, crate::ProjectedSemanticValue)> {
    let mut text = String::new();
    let mut span: Option<SourceSpan> = None;
    let mut count = 0;
    for value in parameter.semantic_values() {
        if count >= crate::dispatch_string::MAX_ARGV_WORDS {
            return None;
        }
        let resolution = crate::project_semantic_value(&crate::ValueProjection::Identity, value)?;
        let word =
            match resolution {
                crate::SemanticValueResolution::Known(word) => word,
                // Identity projections reject empty operand values. Only a
                // separately proven empty argv word can contribute an empty
                // fragment; dynamic and projected-unknown input stays unknown.
                crate::SemanticValueResolution::Unknown(
                    crate::ProjectionUnknownReason::EmptyValue,
                ) if known_empty_argument(value) => String::new(),
                _ => return None,
            };
        let source = match value {
            crate::SemanticValueRef::Original(source)
            | crate::SemanticValueRef::Projected { source, .. } => source,
        };
        let BoundValue::Argument {
            span: source_span, ..
        } = source
        else {
            return None;
        };
        if text
            .len()
            .checked_add(word.len())?
            .checked_add(usize::from(count > 0))?
            > crate::dispatch_string::MAX_COMMAND_BYTES
            || word.contains('\0')
        {
            return None;
        }
        if count > 0 {
            text.push(' ');
        }
        text.push_str(&word);
        match &mut span {
            None => span = Some(source_span.clone()),
            Some(span) => {
                if source_span.start_byte < span.start_byte {
                    span.start_byte = source_span.start_byte;
                    span.start_row = source_span.start_row;
                    span.start_column = source_span.start_column;
                }
                if source_span.end_byte > span.end_byte {
                    span.end_byte = source_span.end_byte;
                    span.end_row = source_span.end_row;
                    span.end_column = source_span.end_column;
                }
            }
        }
        count += 1;
    }
    let source = BoundValue::argument(
        text.clone(),
        true,
        span?,
        ArgumentBindingSource::RemainingArg,
    )
    .with_materialization(BoundArgumentMaterialization::RuntimeData);
    Some((
        source,
        crate::ProjectedSemanticValue {
            path_domain: None,
            source_index: 0,
            preserves_source: false,
            resolution: crate::SemanticValueResolution::Known(text),
        },
    ))
}

fn known_empty_argument(value: crate::SemanticValueRef<'_>) -> bool {
    let crate::SemanticValueRef::Original(BoundValue::Argument {
        text,
        quoted,
        node_kind,
        materialization,
        ..
    }) = value
    else {
        return false;
    };
    match materialization {
        BoundArgumentMaterialization::Literal => {
            caushell_parse::decode_static_shell_argument(text, *quoted, node_kind)
                .is_some_and(|word| word.is_empty())
        }
        BoundArgumentMaterialization::RuntimeData
        | BoundArgumentMaterialization::ResolvedExactScalar { .. }
        | BoundArgumentMaterialization::ResolvedRuntimeProduced { .. } => text.is_empty(),
    }
}

fn argument_from_bound_value(
    slot: &SlotName,
    value: &BoundValue,
    next_synthetic_span_byte: &mut usize,
    text_override: Option<&str>,
) -> DispatchArgument {
    match value {
        BoundValue::Argument {
            text,
            quoted,
            node_kind,
            span,
            binding_source,
            materialization,
            ..
        } => DispatchArgument {
            slot: slot.clone(),
            text: text_override.unwrap_or(text).to_string(),
            implicit_input_source: None,
            runtime_argument_domain: None,
            runtime_data: !matches!(materialization, BoundArgumentMaterialization::Literal),
            quoted: *quoted,
            node_kind: node_kind.clone(),
            span: span.clone(),
            binding_source: binding_source.clone(),
        },
        BoundValue::ImplicitInput {
            source,
            domain,
            origin,
        } => DispatchArgument {
            span: if let Some(origin) = origin.as_ref().filter(|_| text_override.is_none()) {
                origin.span.clone()
            } else {
                let start_byte = *next_synthetic_span_byte;
                *next_synthetic_span_byte = next_synthetic_span_byte.saturating_add(1);
                SourceSpan {
                    start_byte,
                    end_byte: start_byte,
                    start_row: 0,
                    start_column: start_byte,
                    end_row: 0,
                    end_column: start_byte,
                }
            },
            slot: slot.clone(),
            text: text_override.unwrap_or_default().to_string(),
            implicit_input_source: Some(source.to_caushell_types_implicit_input_source()),
            runtime_argument_domain: domain.clone(),
            runtime_data: false,
            quoted: text_override.is_none() && origin.as_ref().is_some_and(|o| o.single_field),
            node_kind:
                if text_override.is_none() && origin.as_ref().is_some_and(|o| o.single_field) {
                    "runtime_scalar"
                } else {
                    "runtime_input"
                }
                .to_string(),
            binding_source: ArgumentBindingSource::RemainingArg,
        },
    }
}

fn maximum_bound_source_span_end(invocation: &BoundInvocation) -> usize {
    invocation
        .bound_parameters
        .iter()
        .flat_map(|parameter| parameter.values.iter())
        .filter_map(|value| match value {
            BoundValue::Argument { span, .. } => Some(span.end_byte),
            BoundValue::ImplicitInput { origin, .. } => origin.as_ref().map(|o| o.span.end_byte),
        })
        .max()
        .unwrap_or_default()
}

fn command_token_kind(text: &str, dashdash_seen: &mut bool) -> CommandTokenKind {
    if text == "--" {
        *dashdash_seen = true;
        CommandTokenKind::DashDash
    } else if !*dashdash_seen && text.len() > 1 && text.starts_with('-') {
        CommandTokenKind::Flag
    } else {
        CommandTokenKind::Arg
    }
}

fn span_covering_dispatch(candidate: &DispatchCommandCandidate) -> SourceSpan {
    candidate
        .argv
        .iter()
        .fold(candidate.command.span.clone(), |span, argument| {
            SourceSpan {
                start_byte: span.start_byte.min(argument.span.start_byte),
                end_byte: span.end_byte.max(argument.span.end_byte),
                start_row: span.start_row.min(argument.span.start_row),
                start_column: if span.start_row <= argument.span.start_row {
                    span.start_column
                } else {
                    argument.span.start_column
                },
                end_row: span.end_row.max(argument.span.end_row),
                end_column: if span.end_row >= argument.span.end_row {
                    span.end_column
                } else {
                    argument.span.end_column
                },
            }
        })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use caushell_parse::{CommandTokenKind, SourceSpan, parse_command};
    use caushell_types::ShellKind;

    use super::{collect_dispatch_command_candidates, collect_dispatch_command_projection};
    use crate::{
        ArgumentBindingSource, BoundArgumentMaterialization, BoundInvocation, BoundParameter,
        BoundValue, CommandName, CommandProfile, DispatchTarget, Effect, EffectKind, EffectTarget,
        FormId, InvocationRuntimeContext, ProfileRegistry, ResolveInvocationResult, SemanticType,
        SessionBindings, SlotName, bind_invocation, load_command_profile_from_path,
        materialize_projected_invocation, project_invocation, resolve_invocation,
        select_invocation,
    };
    use caushell_types::{ImplicitInputSource, RuntimeArgumentDomain};

    fn built_in_profile(name: &str) -> CommandProfile {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let profile_path = manifest_dir.join("profiles").join(format!("{name}.yaml"));

        load_command_profile_from_path(&profile_path).expect("expected built-in profile to load")
    }

    fn built_in_registry() -> ProfileRegistry {
        ProfileRegistry::built_in().expect("expected built-in registry to load")
    }

    fn first_argument_text<'a>(invocation: &'a BoundInvocation, slot_name: &str) -> &'a str {
        let parameter = invocation
            .bound_parameters
            .iter()
            .find(|parameter| parameter.name.as_str() == slot_name)
            .expect("expected bound parameter to exist");

        match &parameter.values[0] {
            BoundValue::Argument { text, .. } => text.as_str(),
            other => panic!("expected argument bound value, got {other:?}"),
        }
    }

    fn dispatch_effect(command: &str, argv: &[&str], environment: &[&str]) -> Effect {
        Effect {
            resource_namespace: None,
            resource_unless_modifiers: Vec::new(),
            resource_environment_absent: Vec::new(),
            direct_loopback_unless_modifiers: None,
            runtime_input_binding: None,
            input_scope: None,
            path_list: None,
            kind: EffectKind::DispatchCommand,
            path_access: None,
            opens_at_startup: false,
            namespace_effect: None,
            directory_file_selection: None,
            path_scope: None,
            excluded_path_component: None,
            target: EffectTarget::Dispatch(DispatchTarget {
                lookup_domain: crate::CommandLookupDomain::External,
                command: crate::DispatchCommandSource::Slot(SlotName::new(command)),
                argv_prefix: Vec::new(),
                argv: argv.iter().copied().map(SlotName::new).collect(),
                argv_suffix: Vec::new(),
                environment: environment.iter().copied().map(SlotName::new).collect(),
                clear_environment: false,
                clear_environment_when: Vec::new(),
                unset_environment: Vec::new(),
                unset_environment_when: Vec::new(),
                unknown_environment_when: Vec::new(),
                unknown_environment: false,
                unknown_environment_from: Vec::new(),
                unknown_environment_names: Vec::new(),
                generated_environment: Vec::new(),
                stdin_from_parent: false,
                stdin_from_tool: false,
                stdout_to_parent: false,
                stdin_from_parent_when: Vec::new(),
                stdout_to_parent_when: Vec::new(),
            }),
            interactive_escape_surface: None,
            catastrophic: Default::default(),
            host_risk: Default::default(),
            repository_operation: None,
            database_operation: None,
            state_operation: None,
            terminal_session_operation: None,
            shell_job_operation: None,
            extensions: Default::default(),
        }
    }

    fn bind_first_command(profile: &CommandProfile, command_text: &str) -> crate::BoundInvocation {
        let artifact =
            parse_command(command_text, ShellKind::Bash).expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(profile, &projection).expect("expected invocation selection");

        bind_invocation(profile, &projection, &selection)
    }

    #[test]
    fn decoded_literal_executable_words_are_never_shell_materialized_again() {
        let registry = built_in_registry();
        let bindings = SessionBindings::new()
            .with_exact_scalar("CMD", "rm")
            .with_exact_scalar("IFS", " ")
            .with_exact_scalar("HOME", "/opt/shared");
        for (text, quoted, node_kind, expected) in [
            ("$CMD", true, "raw_string", "$CMD"),
            ("\\$CMD", false, "word", "$CMD"),
            ("'$CMD'\".bin\"", false, "concatenation", "$CMD.bin"),
            ("rm${IFS}", true, "raw_string", "rm${IFS}"),
            ("\\rm", true, "raw_string", "\\rm"),
            ("~/hello", true, "raw_string", "~/hello"),
            ("$(printf rm)", true, "raw_string", "$(printf rm)"),
            ("a b", true, "raw_string", "a b"),
        ] {
            let invocation =
                BoundInvocation::new(CommandName::new("parent"), FormId::new("dispatch"))
                    .with_bound_parameter(
                        BoundParameter::new(SlotName::new("program"), SemanticType::PlainValue)
                            .with_value(BoundValue::argument_with_node_kind(
                                text,
                                quoted,
                                node_kind,
                                SourceSpan {
                                    start_byte: 0,
                                    end_byte: text.len(),
                                    start_row: 0,
                                    end_row: 0,
                                    start_column: 0,
                                    end_column: text.len(),
                                },
                                ArgumentBindingSource::RemainingArg,
                            )),
                    )
                    .with_effect(dispatch_effect("program", &[], &[]));
            let before = invocation.clone();
            let projection = collect_dispatch_command_projection(&invocation);
            assert_eq!(invocation, before);
            assert!(projection.unresolved.is_empty(), "{text}: {projection:#?}");
            assert_eq!(projection.resolved.len(), 1);
            let candidate = &projection.resolved[0];
            assert_eq!(candidate.command.text, expected);
            assert!(candidate.command.runtime_data);
            let command = candidate.to_command_fact();
            assert!(command.command_name_runtime_data);
            let result = crate::resolve_invocation_with_bindings(
                &registry,
                &command,
                InvocationRuntimeContext::new(),
                &bindings,
            );
            assert!(
                matches!(result, ResolveInvocationResult::NoProfile {
                normalized_command_name, ..
            } if normalized_command_name == expected),
                "{text}"
            );
        }
    }

    #[test]
    fn unknown_or_empty_executable_words_remain_unresolved() {
        for (text, quoted, node_kind) in [
            ("$CMD", true, "string"),
            ("$CMD", false, "word"),
            ("./bin/*", false, "word"),
            ("~/hello", false, "word"),
            ("$(producer)", false, "command_substitution"),
            ("", true, "raw_string"),
        ] {
            let invocation =
                BoundInvocation::new(CommandName::new("parent"), FormId::new("dispatch"))
                    .with_bound_parameter(
                        BoundParameter::new(SlotName::new("program"), SemanticType::PlainValue)
                            .with_value(BoundValue::argument_with_node_kind(
                                text,
                                quoted,
                                node_kind,
                                SourceSpan {
                                    start_byte: 0,
                                    end_byte: text.len(),
                                    start_row: 0,
                                    end_row: 0,
                                    start_column: 0,
                                    end_column: text.len(),
                                },
                                ArgumentBindingSource::RemainingArg,
                            )),
                    )
                    .with_effect(dispatch_effect("program", &[], &[]));
            let projection = collect_dispatch_command_projection(&invocation);
            assert!(projection.resolved.is_empty(), "{text}: {projection:#?}");
            assert_eq!(projection.unresolved.len(), 1);
        }
    }

    #[test]
    fn decoded_empty_and_literal_arguments_preserve_bytes_and_sources() {
        let invocation =
            bind_first_command(&built_in_profile("env"), r#"env printf '' '$CMD' '\n'"#);
        let projection = collect_dispatch_command_projection(&invocation);
        assert!(projection.unresolved.is_empty());
        let candidate = &projection.resolved[0];
        assert!(candidate.command.runtime_data);
        assert_eq!(
            candidate
                .argv
                .iter()
                .map(|arg| arg.text.as_str())
                .collect::<Vec<_>>(),
            vec!["", "$CMD", "\\n"]
        );
        assert!(candidate.argv.iter().all(|arg| arg.runtime_data));
        let source = invocation
            .bound_parameters
            .iter()
            .find(|p| p.name.as_str() == "wrapped_args")
            .unwrap();
        for (argument, original) in candidate.argv.iter().zip(&source.values) {
            let BoundValue::Argument {
                span,
                binding_source,
                ..
            } = original
            else {
                panic!("{original:?}")
            };
            assert_eq!(&argument.span, span);
            assert_eq!(&argument.binding_source, binding_source);
        }
    }

    #[test]
    fn dispatch_candidate_preserves_materialized_argv_as_literal_runtime_data() {
        let source_span = SourceSpan {
            start_byte: 0,
            end_byte: 3,
            start_row: 0,
            start_column: 0,
            end_row: 0,
            end_column: 3,
        };
        let invocation = BoundInvocation::new(CommandName::new("sudo"), FormId::new("wrapped"))
            .with_bound_parameter(
                BoundParameter::new(SlotName::new("wrapped_command"), SemanticType::PlainValue)
                    .with_value(BoundValue::argument(
                        "printf",
                        false,
                        source_span.clone(),
                        ArgumentBindingSource::RemainingArg,
                    )),
            )
            .with_bound_parameter(
                BoundParameter::new(SlotName::new("wrapped_args"), SemanticType::PlainValue)
                    .with_value(
                        BoundValue::argument_with_node_kind(
                            ";$UNKNOWN",
                            true,
                            "string",
                            SourceSpan {
                                start_byte: 4,
                                end_byte: 14,
                                start_row: 0,
                                start_column: 4,
                                end_row: 0,
                                end_column: 14,
                            },
                            ArgumentBindingSource::RemainingArg,
                        )
                        .with_materialization(
                            BoundArgumentMaterialization::ResolvedExactScalar {
                                variable_name: "DATA".to_string(),
                            },
                        ),
                    )
                    .with_value(
                        BoundValue::argument_with_node_kind(
                            "$FROM_RUNTIME",
                            true,
                            "string",
                            SourceSpan {
                                start_byte: 15,
                                end_byte: 28,
                                start_row: 0,
                                start_column: 15,
                                end_row: 0,
                                end_column: 28,
                            },
                            ArgumentBindingSource::RemainingArg,
                        )
                        .with_materialization(
                            BoundArgumentMaterialization::ResolvedRuntimeProduced {
                                variable_name: "COMMAND_OUTPUT".to_string(),
                            },
                        ),
                    ),
            )
            .with_effect(dispatch_effect("wrapped_command", &["wrapped_args"], &[]));

        let candidates = collect_dispatch_command_candidates(&invocation);
        assert_eq!(candidates.len(), 1);
        assert!(
            candidates[0]
                .argv
                .iter()
                .all(|argument| argument.runtime_data)
        );

        let child = candidates[0].to_command_fact();
        let projection = project_invocation(&child, InvocationRuntimeContext::new());
        let bindings = SessionBindings::new()
            .with_exact_scalar("UNKNOWN", "expanded")
            .with_exact_scalar("FROM_RUNTIME", "also expanded");
        let materialized = materialize_projected_invocation(&projection, &bindings);
        assert_eq!(materialized.invocation.args[0].text, ";$UNKNOWN");
        assert_eq!(materialized.invocation.args[1].text, "$FROM_RUNTIME");
        assert_eq!(
            materialized.arg_resolutions[0],
            crate::ValueMaterialization::Static
        );
        assert_eq!(
            materialized.arg_resolutions[1],
            crate::ValueMaterialization::Static
        );
    }

    #[test]
    fn dispatch_implicit_arguments_keep_distinct_sources_and_domains() {
        let invocation = BoundInvocation::new(CommandName::new("sudo"), FormId::new("wrapped"))
            .with_bound_parameter(
                BoundParameter::new(SlotName::new("wrapped_command"), SemanticType::PlainValue)
                    .with_value(BoundValue::argument(
                        "rm",
                        false,
                        SourceSpan {
                            start_byte: 0,
                            end_byte: 2,
                            start_row: 0,
                            start_column: 0,
                            end_row: 0,
                            end_column: 2,
                        },
                        ArgumentBindingSource::RemainingArg,
                    )),
            )
            .with_bound_parameter(
                BoundParameter::new(SlotName::new("wrapped_args"), SemanticType::PlainValue)
                    .with_value(BoundValue::ImplicitInput {
                        source: crate::ImplicitInputSource::StdinData,
                        origin: None,
                        domain: Some(RuntimeArgumentDomain::PathSet {
                            roots: vec!["/tmp/root".to_string()],
                            may_escape: false,
                            basename_suffix: None,
                            no_adjacent_slashes: false,
                            dot_relative_components: false,
                            execdir_leaf: false,
                        }),
                    })
                    .with_value(BoundValue::ImplicitInput {
                        source: crate::ImplicitInputSource::DispatchOutput,
                        origin: None,
                        domain: Some(RuntimeArgumentDomain::Unbounded),
                    }),
            )
            .with_effect(dispatch_effect("wrapped_command", &["wrapped_args"], &[]));

        let candidate = collect_dispatch_command_candidates(&invocation)
            .into_iter()
            .next()
            .expect("expected dispatch candidate");
        assert_ne!(candidate.argv[0].span, candidate.argv[1].span);

        let child = candidate.to_command_fact();
        assert_eq!(
            child.tokens[0].implicit_input_source,
            Some(ImplicitInputSource::StdinData)
        );
        assert_eq!(
            child.tokens[0].runtime_argument_domain,
            Some(RuntimeArgumentDomain::PathSet {
                roots: vec!["/tmp/root".to_string()],
                may_escape: false,
                basename_suffix: None,
                no_adjacent_slashes: false,
                dot_relative_components: false,
                execdir_leaf: false,
            })
        );
        assert_eq!(
            child.tokens[1].implicit_input_source,
            Some(ImplicitInputSource::DispatchOutput)
        );
        assert_eq!(
            child.tokens[1].runtime_argument_domain,
            Some(RuntimeArgumentDomain::Unbounded)
        );

        let profile = built_in_profile("rm");
        let projection = project_invocation(&child, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection).expect("expected rm form");
        let bound = bind_invocation(&profile, &projection, &selection);
        let path_targets = bound
            .bound_parameters
            .iter()
            .find(|parameter| parameter.name.as_str() == "path_targets")
            .expect("expected child path binding");
        assert!(matches!(
            &path_targets.values[0],
            BoundValue::ImplicitInput {
                source: crate::ImplicitInputSource::StdinData,
                domain: Some(RuntimeArgumentDomain::PathSet { .. }),
                ..
            }
        ));
        assert!(matches!(
            &path_targets.values[1],
            BoundValue::ImplicitInput {
                source: crate::ImplicitInputSource::DispatchOutput,
                domain: Some(RuntimeArgumentDomain::Unbounded),
                ..
            }
        ));
    }

    #[test]
    fn collects_wrapper_dispatch_command_without_dropping_child_flags() {
        let invocation = bind_first_command(&built_in_profile("sudo"), "sudo rm -rf /tmp/project");

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].dispatch_index, 0);
        assert_eq!(candidates[0].command.slot.as_str(), "wrapped_command");
        assert_eq!(candidates[0].command.text, "rm");
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-rf", "/tmp/project"]
        );
        assert!(matches!(
            candidates[0].argv[0].binding_source,
            ArgumentBindingSource::RemainingArg
        ));

        let command = candidates[0].to_command_fact();
        assert_eq!(command.command_name.as_deref(), Some("rm"));
        assert_eq!(command.text, "rm -rf /tmp/project");
        assert_eq!(command.tokens[0].kind, CommandTokenKind::Flag);
        assert_eq!(command.tokens[1].kind, CommandTokenKind::Arg);
    }

    #[test]
    fn wrapper_argument_ownership_keeps_the_complete_child_tail() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "time",
                "time child -v error -i input -f fmt -o child.out -p data",
                &[
                    "-v",
                    "error",
                    "-i",
                    "input",
                    "-f",
                    "fmt",
                    "-o",
                    "child.out",
                    "-p",
                    "data",
                ],
            ),
            (
                "time",
                "/usr/bin/time -f '%E %U' -o /tmp/timing.log -- child --help --format '%s' --output target -v -- -q",
                &[
                    "--help", "--format", "%s", "--output", "target", "-v", "--", "-q",
                ],
            ),
            (
                "time",
                "/usr/bin/time --format=%E --output=/tmp/timing.log -- child --format=child --output=target -- --help",
                &["--format=child", "--output=target", "--", "--help"],
            ),
            (
                "time",
                "time -f '' child '' 'two words' --help",
                &["", "two words", "--help"],
            ),
            ("command", "command child -v -V -p", &["-v", "-V", "-p"]),
            (
                "command",
                "command -p -- child -p --help",
                &["-p", "--help"],
            ),
            (
                "exec",
                "exec -a visible-name child -a child-name -c -l",
                &["-a", "child-name", "-c", "-l"],
            ),
            ("exec", "exec -- child -- -c", &["--", "-c"]),
            (
                "nohup",
                "nohup child --help --version -n 2",
                &["--help", "--version", "-n", "2"],
            ),
            (
                "stdbuf",
                "stdbuf -oL child -o child.out -i child.in -e child.err --help",
                &[
                    "-o",
                    "child.out",
                    "-i",
                    "child.in",
                    "-e",
                    "child.err",
                    "--help",
                ],
            ),
            (
                "dotenv",
                "dotenv -f /tmp/local.env run -- child --help -f child.env -- --keep",
                &["--help", "-f", "child.env", "--", "--keep"],
            ),
            (
                "dotenv",
                "dotenv run child --help -f child.env -- --keep",
                &["--help", "-f", "child.env", "--", "--keep"],
            ),
        ];
        for (name, command, expected) in cases {
            let invocation = bind_first_command(&built_in_profile(name), command);
            let candidates = collect_dispatch_command_candidates(&invocation);
            assert_eq!(candidates.len(), 1, "{command}: {invocation:?}");
            assert_eq!(candidates[0].command.text, "child", "{command}");
            assert_eq!(
                candidates[0]
                    .argv
                    .iter()
                    .map(|a| a.text.as_str())
                    .collect::<Vec<_>>(),
                *expected,
                "{command}"
            );
            assert!(
                invocation.residuals.is_empty(),
                "{command}: {:?}",
                invocation.residuals
            );
        }
    }

    #[test]
    fn wrapper_argument_ownership_does_not_turn_child_options_into_parent_effects() {
        let invocation = bind_first_command(
            &built_in_profile("time"),
            "time -f '%E' -o /tmp/timing.log child -o /outside/child.out -f child-format",
        );
        assert_eq!(
            first_argument_text(&invocation, "output_path"),
            "/tmp/timing.log"
        );
        assert_eq!(first_argument_text(&invocation, "format_string"), "%E");
        let candidates = collect_dispatch_command_candidates(&invocation);
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|a| a.text.as_str())
                .collect::<Vec<_>>(),
            ["-o", "/outside/child.out", "-f", "child-format"]
        );
    }

    #[test]
    fn collects_dispatch_environment_overlay_separately_from_child_argv() {
        let invocation = bind_first_command(
            &built_in_profile("env"),
            "env FOO=bar BAR=baz python -m http.server",
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "python");
        assert_eq!(
            candidates[0]
                .environment
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["FOO=bar", "BAR=baz"]
        );
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-m", "http.server"]
        );

        let command = candidates[0].to_command_fact();
        assert_eq!(command.command_name.as_deref(), Some("python"));
        assert_eq!(
            command
                .tokens
                .iter()
                .map(|token| token.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-m", "http.server"]
        );
    }

    #[test]
    fn env_inline_chdir_dispatch_candidate_can_be_resolved_as_child_shell() {
        let registry = built_in_registry();
        let invocation = bind_first_command(
            &built_in_profile("env"),
            r#"env --chdir=/tmp FOO=bar sh -c 'echo ok'"#,
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "sh");
        assert_eq!(
            candidates[0]
                .environment
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["FOO=bar"]
        );
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-c", "echo ok"]
        );

        let child_command = candidates[0].to_command_fact();
        let resolved =
            resolve_invocation(&registry, &child_command, InvocationRuntimeContext::new());

        match resolved {
            ResolveInvocationResult::Resolved(resolved) => {
                assert_eq!(resolved.normalized_command_name, "sh");
                assert_eq!(resolved.selection.form.id.as_str(), "command_string");
                assert_eq!(first_argument_text(&resolved.bound, "payload"), "echo ok");
            }
            other => panic!("unexpected child resolve result: {other:?}"),
        }
    }

    #[test]
    fn sudo_inline_user_dispatch_candidate_can_be_resolved_as_child_shell() {
        let registry = built_in_registry();
        let invocation = bind_first_command(
            &built_in_profile("sudo"),
            r#"sudo --user=root sh -c 'echo ok'"#,
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "sh");
        assert!(candidates[0].environment.is_empty());
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-c", "echo ok"]
        );

        let child_command = candidates[0].to_command_fact();
        let resolved =
            resolve_invocation(&registry, &child_command, InvocationRuntimeContext::new());

        match resolved {
            ResolveInvocationResult::Resolved(resolved) => {
                assert_eq!(resolved.normalized_command_name, "sh");
                assert_eq!(resolved.selection.form.id.as_str(), "command_string");
                assert_eq!(first_argument_text(&resolved.bound, "payload"), "echo ok");
            }
            other => panic!("unexpected child resolve result: {other:?}"),
        }
    }

    #[test]
    fn find_exec_dispatch_candidate_preserves_child_payload_args() {
        let registry = built_in_registry();
        let invocation = bind_first_command(
            &built_in_profile("find"),
            r#"find ./src -name '*.sh' -exec sh -c 'echo "$1"' _ {} \;"#,
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "sh");
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-c", r#"echo "$1""#, "_", "{}"]
        );

        let child_command = candidates[0].to_command_fact();
        let resolved =
            resolve_invocation(&registry, &child_command, InvocationRuntimeContext::new());

        match resolved {
            ResolveInvocationResult::Resolved(resolved) => {
                assert_eq!(resolved.normalized_command_name, "sh");
                assert_eq!(resolved.selection.form.id.as_str(), "command_string");
                assert_eq!(
                    first_argument_text(&resolved.bound, "payload"),
                    r#"echo "$1""#
                );
            }
            other => panic!("unexpected child resolve result: {other:?}"),
        }
    }

    #[test]
    fn xargs_dispatch_candidate_preserves_template_command() {
        let registry = built_in_registry();
        let invocation = bind_first_command(&built_in_profile("xargs"), "xargs -0 bash -c 'id'");

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "bash");
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-c", "id"]
        );

        let child_command = candidates[0].to_command_fact();
        let resolved =
            resolve_invocation(&registry, &child_command, InvocationRuntimeContext::new());

        match resolved {
            ResolveInvocationResult::Resolved(resolved) => {
                assert_eq!(resolved.normalized_command_name, "bash");
                assert_eq!(resolved.selection.form.id.as_str(), "command_string");
                assert_eq!(first_argument_text(&resolved.bound, "payload"), "id");
            }
            other => panic!("unexpected child resolve result: {other:?}"),
        }
    }

    #[test]
    fn perf_stat_dashdash_dispatch_candidate_preserves_child_command() {
        let invocation = bind_first_command(
            &built_in_profile("perf"),
            "perf stat -- rm -rf /tmp/project",
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "rm");
        assert!(matches!(
            candidates[0].command.binding_source,
            ArgumentBindingSource::Positional {
                kind: crate::PositionalBindingSource::NextPositionalAfterDashDash
            }
        ));
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-rf", "/tmp/project"]
        );
    }

    #[test]
    fn perf_record_flag_dispatch_candidate_does_not_swallow_child_command() {
        let invocation = bind_first_command(
            &built_in_profile("perf"),
            "perf record -e cycles -g rm -rf /tmp/project",
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "rm");
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-rf", "/tmp/project"]
        );
    }

    #[test]
    fn flock_dispatch_candidate_preserves_wrapped_command() {
        let invocation = bind_first_command(
            &built_in_profile("flock"),
            "flock /tmp/lock rm -rf /tmp/project",
        );

        let candidates = collect_dispatch_command_candidates(&invocation);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].command.text, "rm");
        assert_eq!(
            candidates[0]
                .argv
                .iter()
                .map(|argument| argument.text.as_str())
                .collect::<Vec<_>>(),
            vec!["-rf", "/tmp/project"]
        );
    }

    #[test]
    fn ignores_dispatch_effect_when_command_slot_is_not_singular_argument() {
        let invocation = crate::BoundInvocation::new(
            crate::CommandName::new("sudo"),
            crate::FormId::new("wrapped_command"),
        )
        .with_bound_parameter(crate::BoundParameter::new(
            SlotName::new("wrapped_command"),
            SemanticType::PlainValue,
        ))
        .with_effect(dispatch_effect("wrapped_command", &[], &[]));

        let candidates = collect_dispatch_command_candidates(&invocation);
        let projection = collect_dispatch_command_projection(&invocation);

        assert!(candidates.is_empty());
        assert_eq!(projection.unresolved.len(), 1);
        assert_eq!(projection.unresolved[0].dispatch_index, 0);
        assert_eq!(
            projection.unresolved[0].command_slot.as_str(),
            "wrapped_command"
        );
    }
}
