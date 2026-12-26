use super::{ExportMode, UnsetMode, export_mode, scalar_identifier, state_visible, unset_mode};
use caushell_parse::{
    CommandFact, CommandToken, CommandTokenKind, ParsedCommandArtifact, StatementTerminator,
};
use caushell_profile::{
    MaterializedShellField, SessionBindings, SessionValue, ValueMaterialization,
    exact_scalar_shell_parameter_reference_value, exact_shell_parameter_reference,
    materialize_exact_shell_parameter_reference_fields, materialize_shell_assignment_value,
};
use caushell_types::{
    CheckRequest, CommandSequenceNo, SessionSummary, SessionVariableBinding, SessionVariableValue,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PositionalParameterMutation {
    Replace(Vec<SessionValue>),
    Shift(usize),
    Forget,
}

pub(crate) fn request_variable_bindings(
    summary: &SessionSummary,
    request: &CheckRequest,
) -> SessionBindings {
    let mut bindings =
        SessionBindings::from_summary_and_shell_state(summary, &request.shell_state_before);
    bindings.inherit_variable_shapes(request.runtime.shell_runtime_capabilities);
    bindings.set_request_home_facts(request.home.as_deref());
    bindings.set_shell_kind(request.shell_kind);
    bindings
}

pub(crate) fn apply_visible_variable_bindings_before_span(
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    span_start_byte: usize,
    observed_at: CommandSequenceNo,
) -> SessionBindings {
    apply_variable_overlay(
        bindings,
        parsed,
        span_start_byte,
        observed_at,
        None,
        None,
        None,
    )
    .bindings
}

pub(crate) fn static_variable_overlay(
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    observed_at: CommandSequenceNo,
) -> super::runtime_variable_overlay::RuntimeVariableOverlay {
    apply_variable_overlay(bindings, parsed, usize::MAX, observed_at, None, None, None)
}

pub(super) struct OverlayContext<'a> {
    pub registry: &'a caushell_profile::ProfileRegistry,
    pub request: &'a CheckRequest,
    pub filesystem: Option<&'a std::sync::Arc<dyn caushell_runner::FilesystemView>>,
    pub loop_locals: &'a std::collections::BTreeMap<usize, Vec<&'a str>>,
}

pub(super) fn apply_variable_overlay(
    mut bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    span_start_byte: usize,
    observed_at: CommandSequenceNo,
    context: Option<OverlayContext<'_>>,
    mut runtime: Option<&mut super::runtime_variable_overlay::RuntimeVariableContext<'_>>,
    capture_limits: Option<caushell_types::AnalysisBudgetPolicy>,
) -> super::runtime_variable_overlay::RuntimeVariableOverlay {
    let registry = context.as_ref().map(|ctx| ctx.registry);
    bindings.set_shell_kind(parsed.shell_kind);
    let mut events = Vec::new();
    let mut touched = std::collections::BTreeSet::new();
    let mut positional_state = None;
    let mut assigned = std::collections::BTreeSet::new();
    let mut state_fences = Vec::new();
    let mut function_mutations = Vec::new();
    let entry = capture_limits.as_ref().map(|_| bindings.clone());
    let mut state_capture = capture_limits.map(super::state_capture::StateCapture::new);
    let mut all_touched = std::collections::BTreeSet::new();
    let mut all_assigned = std::collections::BTreeSet::new();
    let mut captured_function_count = 0;
    let mut event_end = 0;

    for iteration in &parsed.for_loops {
        if iteration.body_span.start_byte <= span_start_byte {
            events.push(VariableOverlayEvent::ForEnter(iteration));
        }
        if iteration.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::ForExit(iteration));
        }
    }

    for definition in &parsed.function_definitions {
        if definition.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::FunctionDefinition(definition));
        }
    }

    for declaration in &parsed.declaration_commands {
        if declaration.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::Declaration(declaration));
        }
    }

    for assignment_command in &parsed.assignment_commands {
        if assignment_command.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::AssignmentCommand(assignment_command));
        }
    }

    for unset in &parsed.unset_commands {
        if unset.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::Unset(unset));
        }
    }

    for site in &parsed.shell_evaluations {
        if site.input.span.end_byte <= span_start_byte {
            events.push(VariableOverlayEvent::Evaluation(site));
        }
    }

    for command in &parsed.commands {
        if command.span.end_byte <= span_start_byte
            && matches!(command.command_name.as_deref(), Some("set" | "shift"))
        {
            events.push(VariableOverlayEvent::SetPositionalParameters(command));
        }
        if (runtime.is_some()
            || bindings.has_variable_facts()
            || !parsed.declaration_commands.is_empty()
            || !parsed.assignment_commands.is_empty())
            && command.span.end_byte <= span_start_byte
        {
            events.push(VariableOverlayEvent::RuntimeCommand(command));
        }
    }

    events.sort_by_key(|event| event.start_byte());

    for event in events {
        // Flush before the next event so early `continue`s in the ordinary
        // replay cannot bypass history recording. Per-event name sets avoid
        // rescanning every previously written variable for every statement.
        capture_event(
            &mut state_capture,
            entry.as_ref(),
            &bindings,
            &touched,
            &assigned,
            &function_mutations[captured_function_count..],
            &positional_state,
            event_end,
        );
        captured_function_count = function_mutations.len();
        all_touched.append(&mut touched);
        all_assigned.append(&mut assigned);
        if state_fences
            .iter()
            .any(|(start, end)| event.start_byte() >= *start && event.start_byte() < *end)
        {
            continue;
        }
        event_end = event.end_byte();
        let start = event.start_byte();
        let read_input = |path: &str| {
            runtime.as_deref()?.assignment_input(parsed, start, path, context.as_ref()?.filesystem?)
        };
        match event {
            VariableOverlayEvent::ForEnter(iteration) => {
                if !state_visible(&iteration.shell_scope_span, span_start_byte) {
                    continue;
                }
                if matches!(
                    bindings.get(&iteration.variable).map(|b| b.value),
                    Some(SessionValue::Structured(_))
                ) || bindings.runtime_variable_target_is_unresolved(&iteration.variable)
                {
                    invalidate_reference_write(
                        &mut bindings,
                        &iteration.variable,
                        &mut assigned,
                        "shell iteration reference value unknown",
                    );
                    continue;
                }
                assigned.insert(iteration.variable.clone());
                let numeric = super::loop_overlay::numeric_iteration(
                    iteration,
                    &bindings,
                    registry,
                    parsed.shell_kind,
                );
                let domain =
                    super::loop_overlay::iteration_domain(iteration, &bindings, parsed.shell_kind);
                let integer_scalar =
                    super::loop_overlay::integer_iteration(iteration, &bindings, parsed.shell_kind);
                if let Some((domain, complete_literal_members)) = domain {
                    let complete_literal_members = complete_literal_members
                        && super::loop_overlay::preserves_literal_iteration_state(
                            iteration,
                            parsed,
                            &bindings,
                            context.as_ref().map(|ctx| (ctx.registry, ctx.request)),
                            &domain,
                        );
                    bindings.insert_iteration_argument_domain(
                        &iteration.variable,
                        domain,
                        complete_literal_members,
                    );
                } else {
                    bindings.insert_opaque_dynamic(
                        &iteration.variable,
                        "unresolved shell iteration list",
                    );
                }
                if numeric {
                    bindings.set_variable_facts(
                        &iteration.variable,
                        caushell_profile::ShellVariableFacts {
                            integer_scalar,
                            scalar_shape: Some(caushell_profile::StdoutScalarShape::ArithmeticText),
                            ..Default::default()
                        },
                    );
                }
            }
            VariableOverlayEvent::ForExit(iteration) => {
                if !state_visible(&iteration.shell_scope_span, span_start_byte) {
                    continue;
                }
                if matches!(
                    bindings.get(&iteration.variable).map(|b| b.value),
                    Some(SessionValue::Structured(_))
                ) || bindings.runtime_variable_target_is_unresolved(&iteration.variable)
                {
                    invalidate_reference_write(
                        &mut bindings,
                        &iteration.variable,
                        &mut assigned,
                        "shell iteration reference final value unknown",
                    );
                    continue;
                }
                // Zero iterations, break and body writes prevent a final-value
                // claim. In particular, never resurrect the pre-loop scalar.
                assigned.insert(iteration.variable.clone());
                bindings.insert_opaque_dynamic(
                    &iteration.variable,
                    "shell iteration final value unknown",
                );
            }
            VariableOverlayEvent::FunctionDefinition(definition) => {
                if state_visible(&definition.shell_scope_span, span_start_byte) {
                    function_mutations.push((
                        super::function_overlay::define_function(
                            &mut bindings,
                            definition,
                            observed_at,
                        ),
                        definition.span.start_byte,
                    ));
                }
            }
            VariableOverlayEvent::Declaration(declaration) => {
                if !state_visible(&declaration.shell_scope_span, span_start_byte) {
                    continue;
                }
                if super::variable_facts::declaration_has_shadow(declaration, &bindings) {
                    invalidate_unknown_scalar_targets(&mut bindings, &mut assigned);
                    continue;
                }
                if super::variable_facts::declaration_prints_only(declaration) {
                    continue;
                }
                let array_facts = super::variable_facts::declaration_arrays(declaration, &bindings);
                if super::structured_variables::declaration(
                    declaration,
                    &mut bindings,
                    &mut assigned,
                    |bindings, name| {
                        if let (Some(capture), Some(entry)) =
                            (state_capture.as_mut(), entry.as_ref())
                        {
                            capture.variable(entry, bindings, name, event_end);
                        }
                    },
                ) {
                    for (name, mut facts) in array_facts {
                        let complete = matches!(bindings.get(&name).map(|b| b.value), Some(SessionValue::Structured(value)) if !value.has_unknown_parts());
                        if !complete {
                            facts.element_shape = None;
                        }
                        if !bindings.runtime_variable_target_is_unresolved(&name) {
                            bindings.set_variable_facts(&name, facts);
                        }
                    }
                    continue;
                }
                if super::declaration_uses_nameref(declaration) {
                    super::variable_facts::invalidate_all(&mut bindings, &mut touched);
                    touched.extend(bindings.variable_names().map(str::to_owned));
                    bindings.mark_shell_state_uncertain("unresolved nameref declaration");
                }
                if declaration.kind == caushell_parse::DeclarationCommandKind::Local
                    && bindings.in_function_scope()
                    && declaration.options.is_empty()
                    && !declaration.assignments.is_empty()
                    && declaration.assignments.iter().all(|a| {
                        scalar_identifier(&a.name)
                            && !bindings.runtime_variable_target_is_unresolved(&a.name)
                            && a.operator == caushell_parse::AssignmentOperator::Assign
                    })
                {
                    // Operands expand before the declaration takes effect.
                    // Keep scalar bytes only in a proved function frame; local
                    // export attributes remain unknown rather than guessed.
                    let values = declaration
                        .assignments
                        .iter()
                        .map(|a| {
                            (
                                classify_assignment_value(&a.value, &bindings),
                                super::variable_facts::assignment(
                                    &a.value,
                                    &bindings,
                                    registry,
                                    parsed.shell_kind,
                                    &read_input,
                                ),
                            )
                        })
                        .collect::<Vec<_>>();
                    for (assignment, (value, facts)) in declaration.assignments.iter().zip(values) {
                        assigned.insert(assignment.name.clone());
                        apply_binding(
                            &mut bindings,
                            SessionVariableBinding::new(
                                assignment.name.clone(),
                                value,
                                false,
                                observed_at,
                            ),
                        );
                        if let (Some(capture), Some(entry)) =
                            (state_capture.as_mut(), entry.as_ref())
                        {
                            capture.variable(entry, &bindings, &assignment.name, event_end);
                        }
                        if declaration.conditional_execution {
                            bindings.insert_opaque_dynamic(
                                &assignment.name,
                                "conditional local assignment",
                            );
                        }
                        if !declaration.conditional_execution
                            || caushell_parse::assignment_dominates_use(
                                &parsed.raw_command,
                                declaration.span.start_byte,
                                span_start_byte,
                            )
                        {
                            bindings.set_variable_facts(&assignment.name, facts);
                        }
                        bindings.set_environment_value(
                            &assignment.name,
                            SessionValue::opaque_dynamic("unresolved local export attribute"),
                        );
                    }
                    for name in &declaration.names {
                        bindings.insert_opaque_dynamic(name, "uninitialised local declaration");
                        bindings.set_environment_value(
                            name,
                            SessionValue::opaque_dynamic("unresolved local export attribute"),
                        );
                    }
                    continue;
                }
                if declaration.kind == caushell_parse::DeclarationCommandKind::Readonly
                    || (declaration.kind != caushell_parse::DeclarationCommandKind::Export
                        && declaration.options.iter().any(|option| {
                            option.starts_with('-')
                                && option[1..]
                                    .chars()
                                    .any(|c| matches!(c, 'n' | 'a' | 'A' | 'r'))
                        }))
                {
                    for name in declaration
                        .names
                        .iter()
                        .map(String::as_str)
                        .chain(declaration.assignments.iter().map(|a| a.name.as_str()))
                    {
                        bindings.mark_unresolved_runtime_variable_target(name);
                    }
                }
                if declaration.kind != caushell_parse::DeclarationCommandKind::Export
                    && declaration.options.iter().any(|option| {
                        option.starts_with('-') && option[1..].contains(['i', 'l', 'u'])
                    })
                {
                    for name in declaration
                        .names
                        .iter()
                        .chain(declaration.assignments.iter().map(|a| &a.name))
                    {
                        bindings.mark_unresolved_runtime_variable_target(name);
                        bindings
                            .insert_opaque_dynamic(name, "unmodeled variable coercion attributes");
                    }
                }
                if declaration.kind != caushell_parse::DeclarationCommandKind::Export {
                    for name in declaration
                        .names
                        .iter()
                        .map(String::as_str)
                        .chain(declaration.assignments.iter().map(|a| a.name.as_str()))
                    {
                        assigned.insert(name.to_owned());
                        bindings.mark_variable_presence_unknown(name);
                    }
                    // Export-affecting declarations beyond plain `export` are
                    // not proved absent merely because the scalar overlay does
                    // not model their option semantics (declare -x, typeset,
                    // etc.). Preserve this uncertainty for tools.
                    for name in declaration
                        .names
                        .iter()
                        .map(String::as_str)
                        .chain(declaration.assignments.iter().map(|a| a.name.as_str()))
                    {
                        bindings.set_environment_value(
                            name,
                            SessionValue::opaque_dynamic("unresolved export declaration"),
                        );
                    }
                    for (name, facts) in array_facts {
                        assigned.insert(name.clone());
                        bindings.set_variable_facts(&name, facts);
                    }
                    continue;
                }
                let mode = export_mode(&declaration.options);
                if matches!(mode, ExportMode::Invalid | ExportMode::Functions) {
                    // Invalid leading options fail before touching operands.
                    // Function export is a separate, not-yet-modeled namespace.
                    continue;
                }
                if mode == ExportMode::Unresolved {
                    invalidate_unknown_scalar_targets(&mut bindings, &mut assigned);
                    continue;
                }
                if declaration
                    .names
                    .iter()
                    .any(|name| name.contains('$') || name.contains('`'))
                {
                    bindings.forget_variable_presence();
                }
                // Declaration-builtin operands expand before the builtin
                // applies any assignment. Unlike a pure assignment command,
                // a later `B=$A` does not see an earlier `A=new` here.
                let values = declaration
                    .assignments
                    .iter()
                    .map(|assignment| {
                        (
                            classify_assignment_value(&assignment.value, &bindings),
                            super::variable_facts::assignment(
                                &assignment.value,
                                &bindings,
                                registry,
                                parsed.shell_kind,
                                &read_input,
                            ),
                        )
                    })
                    .collect::<Vec<_>>();
                for (assignment, (value, facts)) in declaration.assignments.iter().zip(values) {
                    if bindings.runtime_variable_target_is_unresolved(&assignment.name)
                        || matches!(
                            bindings.get(&assignment.name).map(|b| b.value),
                            Some(SessionValue::Structured(_))
                        )
                    {
                        let value =
                            if assignment.operator == caushell_parse::AssignmentOperator::Assign {
                                value
                            } else {
                                SessionValue::structured(
                                    caushell_types::StructuredShellValue::Unknown {
                                        reason: "structured export append".into(),
                                    },
                                )
                            };
                        match super::structured_variables::write(
                            &mut bindings,
                            caushell_types::ShellReferenceTarget::Variable {
                                name: assignment.name.clone(),
                            },
                            value,
                            false,
                        ) {
                            Ok(target) => {
                                assigned.insert(target.clone());
                                if declaration.conditional_execution {
                                    bindings.insert_structured(
                                        &target,
                                        caushell_types::StructuredShellValue::Unknown {
                                            reason: "conditional structured export assignment"
                                                .into(),
                                        },
                                    );
                                }
                            }
                            Err(reason) => {
                                touched.extend(bindings.variable_names().map(str::to_owned));
                                bindings.mark_shell_state_uncertain(reason);
                            }
                        }
                        continue;
                    }
                    assigned.insert(assignment.name.clone());
                    if assignment.operator != caushell_parse::AssignmentOperator::Assign {
                        bindings.insert_opaque_dynamic(
                            &assignment.name,
                            "unresolved export assignment operator",
                        );
                    } else {
                        apply_binding(
                            &mut bindings,
                            SessionVariableBinding::new(
                                assignment.name.clone(),
                                value,
                                mode == ExportMode::Export,
                                observed_at,
                            ),
                        );
                        if let (Some(capture), Some(entry)) =
                            (state_capture.as_mut(), entry.as_ref())
                        {
                            capture.variable(entry, &bindings, &assignment.name, event_end);
                        }
                        if !declaration.conditional_execution
                            && !bindings.runtime_variable_target_is_unresolved(&assignment.name)
                        {
                            bindings.set_variable_facts(&assignment.name, facts);
                        }
                    }
                    if declaration.conditional_execution {
                        bindings.insert_opaque_dynamic(
                            &assignment.name,
                            "conditional export assignment",
                        );
                    }
                }
                for name in declaration
                    .names
                    .iter()
                    .map(String::as_str)
                    .chain(declaration.assignments.iter().map(|a| a.name.as_str()))
                    .filter(|name| scalar_identifier(name))
                {
                    // Exporting an unset name marks an attribute but does not
                    // create a scalar value. Do not persist a fictitious value.
                    if bindings.get(name).is_some() {
                        assigned.insert(name.to_string());
                    }
                    if declaration.conditional_execution {
                        bindings.insert_opaque_dynamic(name, "conditional export attribute");
                        bindings.set_environment_value(
                            name,
                            SessionValue::opaque_dynamic("conditional export attribute"),
                        );
                    } else if mode == ExportMode::Unexport {
                        bindings.unexport(name);
                    } else {
                        // `export NAME` creates a variable symbol even without
                        // a scalar value. `export -n NAME` alone does not.
                        bindings.mark_variable_present(name);
                        bindings.export(name);
                    }
                }
            }
            VariableOverlayEvent::AssignmentCommand(assignment_command) => {
                if !state_visible(&assignment_command.shell_scope_span, span_start_byte) {
                    continue;
                }
                for assignment in &assignment_command.assignments {
                    let structured = assignment.value.node_kind == "array"
                        || bindings.runtime_variable_target_is_unresolved(&assignment.name)
                        || matches!(
                            bindings.get(&assignment.name).map(|b| b.value),
                            Some(SessionValue::Structured(_))
                        );
                    if structured {
                        let value = if assignment.operator
                            != caushell_parse::AssignmentOperator::Assign
                        {
                            super::structured_variables::indexed_array_append_value(
                                &assignment.name,
                                &assignment.value,
                                &bindings,
                            )
                            .unwrap_or_else(|| {
                                SessionValue::structured(
                                    caushell_types::StructuredShellValue::Unknown {
                                        reason: "structured append is unresolved".into(),
                                    },
                                )
                            })
                        } else if assignment.value.node_kind == "array" {
                            let associative = matches!(
                                bindings.get(&assignment.name).map(|b| b.value),
                                Some(SessionValue::Structured(
                                    caushell_types::StructuredShellValue::AssociativeArray { .. }
                                ))
                            );
                            match super::structured_variables::array_value(
                                &assignment.value,
                                associative,
                                &bindings,
                            ) {
                                Ok(value) => value,
                                Err(reason) => {
                                    touched.extend(bindings.variable_names().map(str::to_owned));
                                    bindings.mark_shell_state_uncertain(reason);
                                    SessionValue::structured(
                                        caushell_types::StructuredShellValue::Unknown {
                                            reason: reason.into(),
                                        },
                                    )
                                }
                            }
                        } else {
                            classify_assignment_value(&assignment.value, &bindings)
                        };
                        match super::structured_variables::write(
                            &mut bindings,
                            caushell_types::ShellReferenceTarget::Variable {
                                name: assignment.name.clone(),
                            },
                            value,
                            assignment.value.node_kind == "array",
                        ) {
                            Ok(name) => {
                                assigned.insert(name.clone());
                                if let (Some(capture), Some(entry)) =
                                    (state_capture.as_mut(), entry.as_ref())
                                {
                                    capture.variable(entry, &bindings, &name, event_end);
                                }
                                if assignment_command.conditional_execution {
                                    bindings.insert_structured(
                                        &name,
                                        caushell_types::StructuredShellValue::Unknown {
                                            reason: "conditional structured assignment".into(),
                                        },
                                    );
                                }
                            }
                            Err(reason) => {
                                touched.extend(bindings.variable_names().map(str::to_owned));
                                bindings.mark_shell_state_uncertain(reason);
                            }
                        }
                        continue;
                    }
                    if assignment.operator != caushell_parse::AssignmentOperator::Assign {
                        bindings.forget_variable_facts(&assignment.name);
                        if !matches!(
                            bindings.environment_value(&assignment.name),
                            caushell_profile::EnvironmentValueRef::Absent
                        ) {
                            bindings.set_environment_value(
                                &assignment.name,
                                SessionValue::opaque_dynamic("unresolved assignment operator"),
                            );
                        }
                        continue;
                    }
                    assigned.insert(assignment.name.clone());
                    let facts = if bindings.runtime_variable_target_is_unresolved(&assignment.name)
                    {
                        Default::default()
                    } else {
                        super::variable_facts::assignment(
                            &assignment.value,
                            &bindings,
                            registry,
                            parsed.shell_kind,
                            &read_input,
                        )
                    };
                    let dominates_use = !assignment_command.conditional_execution
                        || caushell_parse::assignment_dominates_use(
                            &parsed.raw_command,
                            assignment_command.span.start_byte,
                            span_start_byte,
                        );
                    let path_domain = if dominates_use
                        && !bindings.runtime_variable_target_is_unresolved(&assignment.name)
                        && bindings.variable_facts(&assignment.name) == Default::default()
                    {
                        caushell_profile::bounded_path_assignment(&assignment.value, &bindings)
                            .or_else(|| {
                                super::stream_records::captured_path_assignment(
                                    &assignment.value,
                                    &bindings,
                                    registry?,
                                    parsed.shell_kind,
                                )
                            })
                    } else {
                        None
                    };
                    let value = classify_assignment_value(&assignment.value, &bindings);
                    apply_binding(
                        &mut bindings,
                        SessionVariableBinding::new(
                            assignment.name.clone(),
                            value,
                            false,
                            observed_at,
                        ),
                    );
                    // A pure assignment command can write the same name more
                    // than once. Retain each possible partial effect, not just
                    // the last value at the end of this event.
                    if let (Some(capture), Some(entry)) = (state_capture.as_mut(), entry.as_ref()) {
                        capture.variable(entry, &bindings, &assignment.name, event_end);
                    }
                    if assignment_command.conditional_execution {
                        // A conditional/isolated assignment is not proof that
                        // an invalidated runtime value became exact again.
                        bindings.insert_opaque_dynamic(
                            &assignment.name,
                            "conditional assignment after runtime write",
                        );
                    }
                    if let Some(domain) = path_domain {
                        bindings.set_argument_domain(&assignment.name, domain);
                    }
                    if dominates_use {
                        bindings.set_variable_facts(&assignment.name, facts);
                    }
                    if assignment_command.conditional_execution
                        && !matches!(
                            bindings.environment_value(&assignment.name),
                            caushell_profile::EnvironmentValueRef::Absent
                        )
                    {
                        bindings.set_environment_value(
                            &assignment.name,
                            SessionValue::opaque_dynamic("conditional or isolated assignment"),
                        );
                    }
                }
            }
            VariableOverlayEvent::Unset(unset) => {
                if !state_visible(&unset.shell_scope_span, span_start_byte) {
                    continue;
                }
                let mode = unset_mode(&unset.options);
                let mut structured_unsets = std::collections::BTreeSet::new();
                if matches!(
                    mode,
                    UnsetMode::Default | UnsetMode::Variables | UnsetMode::Nameref
                ) {
                    let mut handled = true;
                    for name in &unset.names {
                        match super::structured_variables::unset(
                            &mut bindings,
                            name,
                            mode == UnsetMode::Nameref,
                            unset.conditional_execution,
                        ) {
                            Some(Ok(target)) => {
                                structured_unsets.insert(name.clone());
                                assigned.insert(target);
                            }
                            Some(Err(reason)) => {
                                touched.extend(bindings.variable_names().map(str::to_owned));
                                bindings.mark_shell_state_uncertain(reason);
                            }
                            None => {
                                handled = false;
                            }
                        }
                    }
                    if handled {
                        continue;
                    }
                }
                if !matches!(mode, UnsetMode::Functions | UnsetMode::Invalid)
                    && unset.names.iter().any(|n| !scalar_identifier(n))
                {
                    super::variable_facts::invalidate_all(&mut bindings, &mut touched);
                }
                if mode == UnsetMode::Unresolved
                    || (matches!(mode, UnsetMode::Default | UnsetMode::Functions)
                        && unset
                            .names
                            .iter()
                            .any(|name| name.contains('$') || name.contains('`')))
                {
                    function_mutations.extend(
                        super::function_overlay::invalidate_function_targets(
                            &mut bindings,
                            observed_at,
                        )
                        .into_iter()
                        .map(|m| (m, unset.span.start_byte)),
                    );
                }
                match mode {
                    UnsetMode::Invalid => continue,
                    UnsetMode::Nameref | UnsetMode::Unresolved => {
                        // Do not assert exact values for possible indirect or
                        // dynamic targets. Nameref resolution is deferred.
                        invalidate_unknown_scalar_targets(&mut bindings, &mut assigned);
                        continue;
                    }
                    UnsetMode::Default | UnsetMode::Variables | UnsetMode::Functions => {}
                }
                for name in &unset.names {
                    if structured_unsets.contains(name) {
                        continue;
                    }
                    if name.contains('$')
                        || name.contains('`')
                        || (!scalar_identifier(name)
                            && mode != UnsetMode::Functions
                            && bindings.function_binding(name).is_none())
                    {
                        continue;
                    }
                    if let Some(mutation) = super::function_overlay::unset_function_target(
                        &mut bindings,
                        name,
                        mode,
                        unset.conditional_execution,
                        observed_at,
                    ) {
                        function_mutations.push((mutation, unset.span.start_byte));
                    }
                    if mode == UnsetMode::Functions || !scalar_identifier(name) {
                        continue;
                    }
                    assigned.insert(name.clone());
                    if !unset.conditional_execution {
                        bindings.remove(name);
                    } else {
                        bindings.insert_opaque_dynamic(name, "conditional unset");
                        bindings.set_environment_value(
                            name,
                            SessionValue::opaque_dynamic("unresolved unset scope/options"),
                        );
                    }
                }
            }
            VariableOverlayEvent::SetPositionalParameters(command) => {
                if command.command_name.as_deref() == Some("set")
                    && command
                        .tokens
                        .iter()
                        .take_while(|token| token.text != "--")
                        .any(|token| {
                            token.text == "-o"
                                || token.text == "+o"
                                || ((token.text.starts_with('-') || token.text.starts_with('+'))
                                    && token.text[1..].contains('a'))
                                || token.text.contains('$')
                        })
                {
                    // The request protocol carries variable/export facts, not
                    // shell option state. After an allexport mode change, do
                    // not keep asserting that new assignments are unexported.
                    bindings.forget_environment();
                }
                if let Some(mutation) =
                    positional_parameter_mutation_for_command(command, &bindings)
                {
                    let forget = matches!(mutation, PositionalParameterMutation::Forget)
                        || (matches!(positional_state, Some(PositionalParameterMutation::Forget))
                            && matches!(mutation, PositionalParameterMutation::Shift(_)));
                    apply_positional_parameter_mutation(&mut bindings, mutation);
                    positional_state = Some(if forget {
                        PositionalParameterMutation::Forget
                    } else {
                        PositionalParameterMutation::Replace(
                            bindings.positional_parameters().to_vec(),
                        )
                    });
                }
            }
            VariableOverlayEvent::Evaluation(site) => {
                if state_visible(&site.shell_scope_span, span_start_byte) {
                    if let caushell_parse::ShellEvaluationKind::ParameterAssignment {
                        name,
                        array_element,
                        if_null,
                    } = &site.kind
                    {
                        if let Some(name) = name.as_deref().filter(|name| scalar_identifier(name)) {
                            if matches!(
                                bindings.get(name).map(|b| b.value),
                                Some(SessionValue::Structured(_))
                            ) || bindings.runtime_variable_target_is_unresolved(name)
                            {
                                invalidate_reference_write(
                                    &mut bindings,
                                    name,
                                    &mut assigned,
                                    "conditional structured parameter assignment",
                                );
                                continue;
                            }
                            if !array_element
                                && bindings.variable_presence(name)
                                    == caushell_profile::VariablePresence::Present
                                && (!if_null
                                    || bindings.get(name).is_some_and(|b| match b.value {
                                        SessionValue::ExactScalar(v)
                                        | SessionValue::RuntimeProduced { value: v, .. } => {
                                            !v.is_empty()
                                        }
                                        _ => false,
                                    }))
                            {
                                continue;
                            }
                            let mut facts = bindings.variable_facts(name);
                            facts.scalar_shape = None;
                            facts.basename_text = false;
                            facts.element_shape = None;
                            touched.insert(name.into());
                            bindings
                                .insert_opaque_dynamic(name, "conditional parameter assignment");
                            if *array_element || facts.array_kind.is_some() {
                                bindings.mark_unresolved_runtime_variable_target(name);
                            }
                            bindings.set_variable_facts(name, facts);
                        } else {
                            invalidate_unknown_scalar_targets(&mut bindings, &mut assigned);
                        }
                        continue;
                    }
                    if let caushell_parse::ShellEvaluationKind::ArrayElementAssignment {
                        name,
                        index,
                    } = &site.kind
                    {
                        let prefix = &parsed.raw_command[..site.input.span.start_byte];
                        if prefix.trim_end().ends_with('=') && !prefix.trim_end().ends_with("+=") {
                            if let Some(target) = caushell_profile::shell_reference_target(
                                &format!("{name}[{index}]"),
                                &bindings,
                            ) {
                                let value = classify_assignment_value(&site.input, &bindings);
                                if let Ok(target) = super::structured_variables::write(
                                    &mut bindings,
                                    target,
                                    value,
                                    false,
                                ) {
                                    assigned.insert(target.clone());
                                    if site.conditional_execution {
                                        bindings.insert_structured(
                                            &target,
                                            caushell_types::StructuredShellValue::Unknown {
                                                reason: "conditional array element write".into(),
                                            },
                                        );
                                    }
                                    continue;
                                }
                            }
                        }
                        touched.insert(name.clone());
                        bindings.insert_structured(
                            name,
                            caushell_types::StructuredShellValue::Unknown {
                                reason: "unresolved array element write".into(),
                            },
                        );
                    }
                    let old: Vec<_> = bindings
                        .variable_fact_entries()
                        .map(|(n, f)| (n.to_owned(), f))
                        .collect();
                    let arithmetic = matches!(
                        site.kind,
                        caushell_parse::ShellEvaluationKind::Arithmetic
                            | caushell_parse::ShellEvaluationKind::ArithmeticBuiltin
                            | caushell_parse::ShellEvaluationKind::UnresolvedArithmetic
                    ) && !(site.kind
                        == caushell_parse::ShellEvaluationKind::ArithmeticBuiltin
                        && bindings.function_binding("let").is_some());
                    let loop_locals = site
                        .numeric_scope_span
                        .as_ref()
                        .and_then(|scope| context.as_ref()?.loop_locals.get(&scope.start_byte))
                        .map(Vec::as_slice)
                        .unwrap_or_default();
                    let writes =
                        arithmetic.then(|| arithmetic_write_targets(site, &bindings, loop_locals));
                    super::variable_facts::invalidate_evaluation(site, &mut bindings, loop_locals);
                    match writes {
                        Some(Some(names)) => {
                            for name in names {
                                invalidate_reference_write(
                                    &mut bindings,
                                    &name,
                                    &mut assigned,
                                    "arithmetic result bytes are not observed",
                                );
                                let prior_numeric = old.iter().any(|(old_name, facts)| {
                                    old_name == &name
                                        && facts.scalar_shape
                                            == Some(
                                                caushell_profile::StdoutScalarShape::ArithmeticText,
                                            )
                                });
                                let scalar = !matches!(
                                    bindings.get(&name).map(|b| b.value),
                                    Some(SessionValue::Structured(_))
                                );
                                if bindings.shell_state_uncertainty().is_none()
                                    && prior_numeric
                                    && scalar
                                {
                                    bindings.set_variable_facts(
                                        &name,
                                        caushell_profile::ShellVariableFacts {
                                            scalar_shape: Some(
                                                caushell_profile::StdoutScalarShape::ArithmeticText,
                                            ),
                                            ..Default::default()
                                        },
                                    );
                                }
                            }
                        }
                        Some(None) => {
                            invalidate_arithmetic_values(&mut bindings, &mut assigned);
                        }
                        None => {}
                    }
                    touched.extend(
                        old.into_iter()
                            .filter(|(n, f)| bindings.variable_facts(n) != *f)
                            .map(|(n, _)| n),
                    );
                }
            }
            VariableOverlayEvent::RuntimeCommand(command) => {
                if bindings.has_variable_facts() {
                    let old: Vec<_> = bindings
                        .variable_fact_entries()
                        .map(|(n, f)| (n.to_owned(), f))
                        .collect();
                    super::variable_facts::invalidate_command(
                        command,
                        parsed,
                        span_start_byte,
                        registry,
                        &mut bindings,
                    );
                    touched.extend(
                        old.into_iter()
                            .filter(|(n, f)| bindings.variable_facts(n) != *f)
                            .map(|(n, _)| n),
                    );
                }
                if let Some(runtime) = runtime.as_deref_mut() {
                    if let Some(fence) = runtime.apply_command(
                        command,
                        parsed,
                        span_start_byte,
                        &mut bindings,
                        &mut touched,
                        &mut function_mutations,
                        &mut state_capture,
                        &mut positional_state,
                    ) {
                        state_fences.push(fence);
                    }
                }
            }
        }
    }

    capture_event(
        &mut state_capture,
        entry.as_ref(),
        &bindings,
        &touched,
        &assigned,
        &function_mutations[captured_function_count..],
        &positional_state,
        event_end,
    );
    all_touched.append(&mut touched);
    all_assigned.append(&mut assigned);

    super::runtime_variable_overlay::RuntimeVariableOverlay {
        bindings,
        touched: all_touched,
        positional_state,
        assigned: all_assigned,
        state_fences,
        function_mutations,
        state_capture,
    }
}

fn capture_event(
    capture: &mut Option<super::state_capture::StateCapture>,
    entry: Option<&SessionBindings>,
    bindings: &SessionBindings,
    touched: &std::collections::BTreeSet<String>,
    assigned: &std::collections::BTreeSet<String>,
    function_mutations: &[(caushell_runner::PendingMutation, usize)],
    positionals: &Option<PositionalParameterMutation>,
    end: usize,
) {
    let (Some(capture), Some(entry)) = (capture.as_mut(), entry) else {
        return;
    };
    for name in touched.union(assigned) {
        capture.variable(entry, bindings, name, end);
    }
    for (mutation, _) in function_mutations {
        let name = match mutation {
            caushell_runner::PendingMutation::UpsertFunctionBinding { binding } => &binding.name,
            caushell_runner::PendingMutation::UnsetFunction { name, .. } => name,
            _ => continue,
        };
        capture.function(entry, bindings, name, end);
    }
    if positionals.is_some() {
        capture.positionals(entry, bindings, end);
    }
}

fn invalidate_unknown_scalar_targets(
    bindings: &mut SessionBindings,
    assigned: &mut std::collections::BTreeSet<String>,
) {
    bindings.forget_variable_presence();
    let names = bindings
        .variable_names()
        .map(str::to_string)
        .collect::<Vec<_>>();
    bindings.forget_environment();
    for name in names {
        assigned.insert(name.clone());
        bindings.insert_opaque_dynamic(&name, "unresolved scalar state target");
        bindings.set_environment_value(
            &name,
            SessionValue::opaque_dynamic("unresolved scalar state target"),
        );
    }
}

fn arithmetic_write_targets(
    site: &caushell_parse::ShellEvaluationSite,
    bindings: &SessionBindings,
    loop_locals: &[&str],
) -> Option<std::collections::BTreeSet<String>> {
    use caushell_parse::ArithmeticReference as R;
    fn walk(
        refs: &[R],
        bindings: &SessionBindings,
        loop_locals: &[&str],
        names: &mut std::collections::BTreeSet<String>,
        depth: usize,
    ) -> Option<()> {
        if depth >= 16 || refs.len() > 256 {
            return None;
        }
        let numeric = |name: &str| {
            loop_locals.contains(&name)
                || bindings.variable_facts(name).scalar_shape
                    == Some(caushell_profile::StdoutScalarShape::ArithmeticText)
                || exact_scalar_shell_parameter_reference_value(&format!("${{{name}}}"), bindings)
                    .is_some_and(|v| super::variable_facts::arithmetic_text(&v))
        };
        for reference in refs {
            match reference {
                R::Assignment {
                    name,
                    value,
                    reads_previous,
                } => {
                    if !scalar_identifier(name) {
                        return None;
                    }
                    if *reads_previous && !numeric(name) {
                        return None;
                    }
                    names.insert(name.clone());
                    walk(value, bindings, loop_locals, names, depth + 1)?;
                }
                R::Optional(items) => walk(items, bindings, loop_locals, names, depth + 1)?,
                R::ArithmeticExpansion(text) => walk(
                    &caushell_parse::parse_arithmetic_references(text)?,
                    bindings,
                    loop_locals,
                    names,
                    depth + 1,
                )?,
                R::Variable(name) if numeric(name) => {}
                R::Array {
                    name,
                    index,
                    read_value,
                } => {
                    walk(
                        &caushell_parse::parse_arithmetic_references(index)?,
                        bindings,
                        loop_locals,
                        names,
                        depth + 1,
                    )?;
                    if !read_value {
                        names.insert(name.clone());
                    } else if !caushell_profile::exact_scalar_shell_parameter_reference_value(
                        &format!("${{{name}[{index}]}}"),
                        bindings,
                    )
                    .is_some_and(|v| super::variable_facts::arithmetic_text(&v))
                    {
                        return None;
                    }
                }
                R::ExpandedWord {
                    text,
                    quoted,
                    node_kind,
                } if caushell_profile::materialize_shell_assignment_value(
                    text, *quoted, node_kind, bindings,
                )
                .is_some_and(|v| super::variable_facts::arithmetic_text(&v)) => {}
                _ => return None,
            }
        }
        Some(())
    }
    let mut names = std::collections::BTreeSet::new();
    walk(
        &caushell_parse::parse_arithmetic_references(&site.input.text)?,
        bindings,
        loop_locals,
        &mut names,
        0,
    )?;
    Some(names)
}

fn invalidate_arithmetic_values(
    bindings: &mut SessionBindings,
    assigned: &mut std::collections::BTreeSet<String>,
) {
    let names: Vec<_> = bindings.variable_names().map(str::to_owned).collect();
    for name in names {
        let facts = bindings.variable_facts(&name);
        if matches!(
            bindings.get(&name).map(|b| b.value),
            Some(SessionValue::Structured(
                caushell_types::StructuredShellValue::NameReference { .. }
            ))
        ) {
            continue;
        }
        let structured = matches!(
            bindings.get(&name).map(|b| b.value),
            Some(SessionValue::Structured(_))
        );
        assigned.insert(name.clone());
        if structured {
            bindings.insert_structured(
                &name,
                caushell_types::StructuredShellValue::Unknown {
                    reason: "arithmetic state effects are unresolved".into(),
                },
            );
        } else {
            bindings.insert_opaque_dynamic(&name, "arithmetic result bytes are not observed");
        }
        bindings.set_variable_facts(&name, facts);
    }
    bindings.forget_variable_presence();
}

fn invalidate_reference_write(
    bindings: &mut SessionBindings,
    name: &str,
    assigned: &mut std::collections::BTreeSet<String>,
    reason: &str,
) {
    match caushell_profile::shell_write_target(
        bindings,
        caushell_types::ShellReferenceTarget::Variable { name: name.into() },
    ) {
        Ok(target) => {
            let name = caushell_profile::reference_name(&target)
                .unwrap()
                .to_owned();
            let structured = !matches!(
                target,
                caushell_types::ShellReferenceTarget::Variable { .. }
            ) || matches!(
                bindings.get(&name).map(|b| b.value),
                Some(SessionValue::Structured(_))
            );
            assigned.insert(name.clone());
            if structured {
                bindings.insert_structured(
                    &name,
                    caushell_types::StructuredShellValue::Unknown {
                        reason: reason.into(),
                    },
                );
            } else {
                bindings.insert_opaque_dynamic(&name, reason);
            }
        }
        Err(reason) => {
            assigned.extend(bindings.variable_names().map(str::to_owned));
            bindings.mark_shell_state_uncertain(reason);
        }
    }
}

enum VariableOverlayEvent<'a> {
    Evaluation(&'a caushell_parse::ShellEvaluationSite),
    ForEnter(&'a caushell_parse::ForLoopFact),
    ForExit(&'a caushell_parse::ForLoopFact),
    FunctionDefinition(&'a caushell_parse::FunctionDefinitionFact),
    Declaration(&'a caushell_parse::DeclarationCommandFact),
    AssignmentCommand(&'a caushell_parse::AssignmentCommandFact),
    Unset(&'a caushell_parse::UnsetCommandFact),
    SetPositionalParameters(&'a CommandFact),
    RuntimeCommand(&'a CommandFact),
}

impl VariableOverlayEvent<'_> {
    fn end_byte(&self) -> usize {
        match self {
            Self::Evaluation(site) => site.input.span.end_byte,
            Self::ForEnter(iteration) => iteration.body_span.start_byte,
            Self::ForExit(iteration) => iteration.span.end_byte,
            Self::FunctionDefinition(definition) => definition.span.end_byte,
            Self::Declaration(declaration) => declaration.span.end_byte,
            Self::AssignmentCommand(command) => command.span.end_byte,
            Self::Unset(unset) => unset.span.end_byte,
            Self::SetPositionalParameters(command) | Self::RuntimeCommand(command) => {
                command.span.end_byte
            }
        }
    }

    fn start_byte(&self) -> usize {
        match self {
            Self::Evaluation(site) => site.input.span.end_byte,
            Self::ForEnter(iteration) => iteration.body_span.start_byte,
            Self::ForExit(iteration) => iteration.span.end_byte,
            Self::FunctionDefinition(definition) => definition.span.start_byte,
            Self::Declaration(declaration) => declaration.span.start_byte,
            Self::AssignmentCommand(assignment_command) => assignment_command.span.start_byte,
            Self::Unset(unset) => unset.span.start_byte,
            Self::SetPositionalParameters(command) => command.span.start_byte,
            Self::RuntimeCommand(command) => command.span.start_byte,
        }
    }
}

fn set_dashdash_positional_values(
    command: &CommandFact,
    bindings: &SessionBindings,
) -> Option<PositionalParameterMutation> {
    if command.tokens.first()?.kind != CommandTokenKind::DashDash {
        return None;
    }

    let mut values = Vec::new();
    for token in command.tokens.iter().skip(1) {
        if token.kind == CommandTokenKind::DashDash {
            return None;
        }
        match set_positional_token_values(token, bindings) {
            SetPositionalTokenValues::Values(token_values) => values.extend(token_values),
            SetPositionalTokenValues::UnknownArity => {
                return Some(PositionalParameterMutation::Forget);
            }
        }
    }

    Some(PositionalParameterMutation::Replace(values))
}

enum SetPositionalTokenValues {
    Values(Vec<SessionValue>),
    UnknownArity,
}

fn set_positional_token_values(
    token: &CommandToken,
    bindings: &SessionBindings,
) -> SetPositionalTokenValues {
    if let Some(fields) =
        materialize_exact_shell_parameter_reference_fields(&token.text, token.quoted, bindings)
    {
        let Some(values) = fields
            .into_iter()
            .map(materialized_shell_field_to_session_value)
            .collect::<Option<Vec<_>>>()
        else {
            return SetPositionalTokenValues::UnknownArity;
        };
        return SetPositionalTokenValues::Values(values);
    }

    if let Some(value) = exact_set_positional_token_value(token, bindings) {
        return SetPositionalTokenValues::Values(vec![SessionValue::exact_scalar(value)]);
    }

    if token.quoted && contains_unescaped_dynamic_syntax(&token.text) {
        return SetPositionalTokenValues::Values(vec![SessionValue::opaque_dynamic(
            token.text.clone(),
        )]);
    }

    SetPositionalTokenValues::UnknownArity
}

pub(super) fn materialized_shell_field_to_session_value(
    field: MaterializedShellField,
) -> Option<SessionValue> {
    match field.resolution {
        ValueMaterialization::ResolvedExactScalar { .. }
        | ValueMaterialization::ResolvedShellWord { .. } => {
            Some(SessionValue::exact_scalar(field.text))
        }
        ValueMaterialization::ResolvedRuntimeProduced { kind, .. } => {
            Some(SessionValue::runtime_produced(field.text, kind))
        }
        _ => None,
    }
}

pub(crate) fn positional_parameter_mutation_for_command(
    command: &CommandFact,
    bindings: &SessionBindings,
) -> Option<PositionalParameterMutation> {
    if !command_can_update_current_shell(command) {
        return None;
    }

    match command.command_name.as_deref()? {
        "set" => set_dashdash_positional_values(command, bindings),
        "shift" => shift_positional_parameters(command, bindings),
        _ => None,
    }
}

fn command_can_update_current_shell(command: &CommandFact) -> bool {
    !command.in_pipeline
        && command.terminator != Some(StatementTerminator::Background)
        && command.subshell_span.is_none()
        && command.control_flow_span.is_none()
}

pub(crate) fn apply_positional_parameter_mutation(
    bindings: &mut SessionBindings,
    mutation: PositionalParameterMutation,
) {
    match mutation {
        PositionalParameterMutation::Replace(values) => {
            bindings.replace_positional_parameters(values);
        }
        PositionalParameterMutation::Shift(count) => {
            bindings.shift_positional_frame(count);
        }
        PositionalParameterMutation::Forget => {
            bindings.forget_positional_parameters();
        }
    }
}

fn shift_positional_parameters(
    command: &CommandFact,
    bindings: &SessionBindings,
) -> Option<PositionalParameterMutation> {
    let count = match command.tokens.as_slice() {
        [] => 1,
        [token] if token.kind == CommandTokenKind::Arg => {
            let Some(value) = exact_set_positional_token_value(token, bindings) else {
                // An unknown count can change any positional index. It is
                // not evidence that shift was invalid or did nothing.
                return Some(PositionalParameterMutation::Forget);
            };
            value.parse::<usize>().ok()?
        }
        _ => return None,
    };

    if !bindings.positional_parameters_are_complete()
        && (!bindings.has_positional_runtime_tail() || count > bindings.positional_parameters().len())
    {
        return Some(PositionalParameterMutation::Forget);
    }
    if count > bindings.positional_parameters().len() {
        return None;
    }

    Some(PositionalParameterMutation::Shift(count))
}

fn exact_set_positional_token_value(
    token: &CommandToken,
    bindings: &SessionBindings,
) -> Option<String> {
    // A native argv field has already crossed quote removal/materialization.
    // Its old source node kind (e.g. simple_expansion for $1) is not a reason
    // to parse the decoded bytes as shell source again or forget its value.
    if token.runtime_data && token.implicit_input_source.is_none() {
        return Some(token.text.clone());
    }
    if exact_shell_parameter_reference(&token.text).is_some() {
        let value = exact_scalar_shell_parameter_reference_value(&token.text, bindings)?;
        return (token.quoted || is_plain_unquoted_set_arg_literal(&value)).then_some(value);
    }

    match token.node_kind.as_str() {
        "raw_string" | "ansi_c_string" | "number" => Some(token.text.clone()),
        "string" if is_plain_quoted_literal(&token.text) => Some(token.text.clone()),
        "word" if is_plain_unquoted_set_arg_literal(&token.text) => Some(token.text.clone()),
        _ => None,
    }
}

pub(crate) fn command_environment_bindings(
    base: &SessionBindings,
    parsed: &ParsedCommandArtifact,
    command_ref: &caushell_runner::ParsedCommandRef,
) -> SessionBindings {
    super::execution_environment(base, parsed, command_ref).projected_bindings()
}

pub(crate) fn classify_assignment_value(
    value: &caushell_parse::AssignmentValueFact,
    bindings: &SessionBindings,
) -> SessionVariableValue {
    match value.node_kind.as_str() {
        "empty" => SessionVariableValue::exact_scalar(String::new()),
        "raw_string" | "ansi_c_string" | "number" => {
            SessionVariableValue::exact_scalar(value.text.clone())
        }
        "string" if is_plain_quoted_literal(&value.text) => {
            SessionVariableValue::exact_scalar(value.text.clone())
        }
        "word" if is_plain_unquoted_literal(&value.text) => {
            SessionVariableValue::exact_scalar(value.text.clone())
        }
        _ => materialize_shell_assignment_value(
            &value.text,
            value.quoted,
            &value.node_kind,
            bindings,
        )
        .map(SessionVariableValue::exact_scalar)
        .unwrap_or_else(|| SessionVariableValue::opaque_dynamic(value.text.clone())),
    }
}

fn apply_binding(bindings: &mut SessionBindings, binding: SessionVariableBinding) {
    match binding.value {
        SessionVariableValue::Structured(value) => bindings.insert_structured(&binding.name, value),
        SessionVariableValue::ExactScalar(value) => {
            bindings.insert_exact_scalar(&binding.name, value);
        }
        SessionVariableValue::RuntimeProduced { value, kind } => {
            bindings.insert_runtime_produced(&binding.name, value, kind);
        }
        SessionVariableValue::OpaqueDynamic { repr } => {
            bindings.insert_opaque_dynamic(&binding.name, repr);
        }
        SessionVariableValue::RuntimeInput { source, capture } => {
            bindings.insert_runtime_input(&binding.name, source, capture);
        }
    }
    if binding.exported {
        bindings.export(&binding.name);
    }
}

fn is_plain_quoted_literal(text: &str) -> bool {
    !text.contains('\\') && !contains_unescaped_dynamic_syntax(text)
}

fn is_plain_unquoted_literal(text: &str) -> bool {
    !text.contains('\\') && !text.contains('~') && !contains_unescaped_dynamic_syntax(text)
}

fn is_plain_unquoted_set_arg_literal(text: &str) -> bool {
    is_plain_unquoted_literal(text)
        && !text
            .chars()
            .any(|ch| matches!(ch, '*' | '?' | '[' | ']' | '{' | '}'))
}

fn contains_unescaped_dynamic_syntax(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }

        if bytes[index] == b'$' || bytes[index] == b'`' {
            return true;
        }

        index += 1;
    }

    false
}
