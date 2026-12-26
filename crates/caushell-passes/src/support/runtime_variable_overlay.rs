//! Ordered shell-state effects, shared with the static assignment overlay.
//! The registry supplies semantics; this module does not know wait/read names.
use std::collections::{BTreeMap, BTreeSet};

use caushell_parse::{CommandFact, ParsedCommandArtifact, StatementTerminator};
use caushell_profile::{
    InvocationRuntimeContext, ProfileRegistry, ResolveInvocationArtifactResult, SessionBindings,
    SessionValue, materialize_command_name, materialize_projected_invocation, project_invocation,
    resolve_invocation_artifact_with_bindings, runtime_variable_writes,
};
use caushell_types::{
    CheckRequest, CommandSequenceNo, SessionAliasBinding, SessionFunctionBinding, SessionSummary,
};

use super::variable_overlay::{
    OverlayContext, apply_variable_overlay, apply_visible_variable_bindings_before_span,
};
use super::{apply_alias_command, expand_alias_chain, request_variable_bindings};

pub(crate) struct RuntimeVariableOverlay {
    pub bindings: SessionBindings,
    pub touched: BTreeSet<String>,
    pub positional_state: Option<super::PositionalParameterMutation>,
    pub assigned: BTreeSet<String>,
    /// State-only fences. Commands remain present for conservative risk auditing.
    pub state_fences: Vec<(usize, usize)>,
    pub function_mutations: Vec<(caushell_runner::PendingMutation, usize)>,
    pub state_capture: Option<super::state_capture::StateCapture>,
}

/// Explicit replay interface for static consumers that otherwise reconstruct
/// stale variables independently of invocation resolution.
pub(crate) trait VariableBindingReplay {
    fn base(&self) -> &SessionBindings;
    fn filesystem_view(&self) -> Option<&std::sync::Arc<dyn caushell_runner::FilesystemView>> {
        None
    }
    fn apply_before(
        &self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
    ) -> SessionBindings;
}

impl VariableBindingReplay for SessionBindings {
    fn base(&self) -> &SessionBindings {
        self
    }
    fn apply_before(
        &self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
    ) -> SessionBindings {
        apply_visible_variable_bindings_before_span(bindings, parsed, end, observed_at)
    }
}

impl std::ops::Deref for dyn VariableBindingReplay + '_ {
    type Target = SessionBindings;
    fn deref(&self) -> &SessionBindings {
        self.base()
    }
}

pub(crate) struct RuntimeBindingReplay<'a> {
    pub registry: &'a ProfileRegistry,
    pub request: &'a CheckRequest,
    pub bindings: &'a SessionBindings,
    pub filesystem: Option<std::sync::Arc<dyn caushell_runner::FilesystemView>>,
}
impl VariableBindingReplay for RuntimeBindingReplay<'_> {
    fn base(&self) -> &SessionBindings {
        self.bindings
    }
    fn filesystem_view(&self) -> Option<&std::sync::Arc<dyn caushell_runner::FilesystemView>> {
        self.filesystem.as_ref()
    }
    fn apply_before(
        &self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
    ) -> SessionBindings {
        apply_runtime_variable_bindings_before_span(
            self.registry,
            self.request,
            bindings,
            parsed,
            end,
            observed_at,
        )
    }
}
impl std::ops::Deref for RuntimeBindingReplay<'_> {
    type Target = SessionBindings;
    fn deref(&self) -> &SessionBindings {
        self.bindings
    }
}

pub(crate) struct RebasedBindingReplay<'a> {
    pub parent: &'a dyn VariableBindingReplay,
    pub bindings: SessionBindings,
}
impl VariableBindingReplay for RebasedBindingReplay<'_> {
    fn base(&self) -> &SessionBindings {
        &self.bindings
    }
    fn filesystem_view(&self) -> Option<&std::sync::Arc<dyn caushell_runner::FilesystemView>> {
        self.parent.filesystem_view()
    }
    fn apply_before(
        &self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
    ) -> SessionBindings {
        self.parent.apply_before(bindings, parsed, end, observed_at)
    }
}

pub(crate) fn runtime_visible_variable_bindings_before_span(
    registry: &ProfileRegistry,
    summary: &SessionSummary,
    request: &CheckRequest,
    parsed: &ParsedCommandArtifact,
    span_start_byte: usize,
    observed_at: CommandSequenceNo,
) -> SessionBindings {
    apply_runtime_variable_bindings_before_span(
        registry,
        request,
        request_variable_bindings(summary, request),
        parsed,
        span_start_byte,
        observed_at,
    )
}

pub(crate) fn apply_runtime_variable_bindings_before_span(
    registry: &ProfileRegistry,
    request: &CheckRequest,
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    span_start_byte: usize,
    observed_at: CommandSequenceNo,
) -> SessionBindings {
    runtime_variable_overlay(
        registry,
        request,
        bindings,
        parsed,
        span_start_byte,
        observed_at,
    )
    .bindings
}

pub(crate) fn runtime_variable_overlay(
    registry: &ProfileRegistry,
    request: &CheckRequest,
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    span_start_byte: usize,
    observed_at: CommandSequenceNo,
) -> RuntimeVariableOverlay {
    runtime_context(registry, request, &bindings, None, None).replay(
        bindings,
        parsed,
        span_start_byte,
        observed_at,
        None,
    )
}

pub(crate) fn runtime_variable_overlay_with_history(
    registry: &ProfileRegistry,
    request: &CheckRequest,
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    observed_at: CommandSequenceNo,
    limits: caushell_types::AnalysisBudgetPolicy,
    session: caushell_query::QuerySession<'_>,
    candidates: &TopLevelRuntimeCandidates,
) -> RuntimeVariableOverlay {
    runtime_context(registry, request, &bindings, Some(limits), Some(session)).replay(
        bindings,
        parsed,
        usize::MAX,
        observed_at,
        Some(candidates),
    )
}

/// Shared by the two top-level replays with the same entry aliases and functions.
#[derive(Default)]
pub(crate) struct TopLevelRuntimeCandidates {
    first_end: std::cell::OnceCell<Option<usize>>,
    filesystem: Option<std::sync::Arc<dyn caushell_runner::FilesystemView>>,
}

impl TopLevelRuntimeCandidates {
    pub(crate) fn new(filesystem: std::sync::Arc<dyn caushell_runner::FilesystemView>) -> Self {
        Self { filesystem: Some(filesystem), ..Self::default() }
    }

    fn any_before(
        &self,
        commands: &[CommandFact],
        end: usize,
        is_candidate: impl Fn(&CommandFact) -> bool,
    ) -> bool {
        // Prefix membership depends on the earliest end byte, not command order.
        let first = self.first_end.get_or_init(|| {
            let mut earliest = None;
            for command in commands {
                let pos = command.span.end_byte;
                if earliest.is_none_or(|prev| pos < prev) && is_candidate(command) {
                    earliest = Some(pos);
                }
            }
            earliest
        });
        first.is_some_and(|pos| pos <= end)
    }

    pub(crate) fn bindings_before_span(
        &self,
        registry: &ProfileRegistry,
        request: &CheckRequest,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        session: Option<caushell_query::QuerySession<'_>>,
    ) -> SessionBindings {
        runtime_context(registry, request, &bindings, None, session)
            .replay(bindings, parsed, end, request.sequence_no, Some(self))
            .bindings
    }
}

pub(super) fn bindings_for_numeric_proof(
    registry: &ProfileRegistry,
    request: &CheckRequest,
    bindings: SessionBindings,
    parsed: &ParsedCommandArtifact,
    before: usize,
) -> SessionBindings {
    // The proof must not assume the loop counter it is proving.
    runtime_context(registry, request, &bindings, None, None)
        .replay_events(
            bindings,
            parsed,
            before,
            request.sequence_no,
            &BTreeMap::new(),
            None,
        )
        .bindings
}

fn runtime_context<'a>(
    registry: &'a ProfileRegistry,
    request: &'a CheckRequest,
    bindings: &SessionBindings,
    capture_limits: Option<caushell_types::AnalysisBudgetPolicy>,
    session: Option<caushell_query::QuerySession<'a>>,
) -> RuntimeVariableContext<'a> {
    RuntimeVariableContext {
        registry,
        request,
        depth: 0,
        aliases: bindings
            .alias_bindings()
            .map(|binding| (binding.name.clone(), binding.clone()))
            .collect(),
        can_prove_termination: true,
        return_paths: None,
        capture_limits,
        session,
        observations: Vec::new(),
        entry_cwd: caushell_runner::EffectiveCwd::known(request.shell_state_before.cwd()),
        source_scopes: Vec::new(),
        sourced: false,
        work: std::rc::Rc::new(std::cell::Cell::new(1024usize)),
    }
}

pub(super) struct RuntimeVariableContext<'a> {
    registry: &'a ProfileRegistry,
    request: &'a CheckRequest,
    depth: u8,
    aliases: BTreeMap<String, SessionAliasBinding>,
    can_prove_termination: bool,
    /// Possible exits from this function/source replay, never shell exit fences.
    return_paths: Option<SessionBindings>,
    capture_limits: Option<caushell_types::AnalysisBudgetPolicy>,
    session: Option<caushell_query::QuerySession<'a>>,
    observations: Vec<(ResolveInvocationArtifactResult, SessionBindings)>,
    entry_cwd: caushell_runner::EffectiveCwd,
    source_scopes: Vec<super::source_state::SourceStateScope>,
    sourced: bool,
    work: std::rc::Rc<std::cell::Cell<usize>>,
}

impl RuntimeVariableContext<'_> {
    pub(super) fn assignment_input(
        &self,
        parsed: &ParsedCommandArtifact,
        start: usize,
        path: &str,
        view: &std::sync::Arc<dyn caushell_runner::FilesystemView>,
    ) -> Option<String> {
        use super::StaticFileContent;
        use caushell_runner::{EffectiveCwd, MAX_FILE_CONTENT_BYTES};
        use caushell_types::{PathTargetAccess, SemanticResolution};

        let entry = super::current_file_content_at_entry(self.request, view.as_ref())?;
        let (cwd, cwds) = crate::passes::assignment_input_cwds(
            parsed, self.request, &self.entry_cwd, &self.observations, start,
        )?;
        let mut path = std::path::PathBuf::from(path);
        if path.is_relative() {
            let EffectiveCwd::Known(base) = cwd else { return None };
            path = std::path::Path::new(&base).join(path);
        }
        let path = path.to_str()?;
        let mut namespace = crate::path::namespace::NamespaceResolver::new(view.clone());
        let SemanticResolution::Resolved { value } =
            namespace.resolve(path, PathTargetAccess::Follow).0
        else {
            return None;
        };
        let target = value.concrete_path()?;
        let source_content = |paths: &[&str]| {
            if cwds.is_empty() {
                return entry.clone();
            }
            let graph = caushell_graph::SessionGraph::new();
            let summary = SessionSummary::new();
            let session = self
                .session
                .unwrap_or_else(|| caushell_query::QuerySession::new(&graph, &summary));
            super::static_file_content_before_scoped_command(
                session,
                self.registry,
                self.request,
                parsed,
                cwds.len(),
                paths,
                &self.observations,
                &cwds,
                Some(entry.clone()),
                None,
                Some(view),
            )
        };
        let content = super::static_file_content_for_resolved_path(
            &mut namespace, path, target, &source_content,
        );
        match content {
            StaticFileContent::Known(text) => Some(text),
            StaticFileContent::Unknown => None,
            StaticFileContent::Unobserved => {
                let file = view.read_file(target, MAX_FILE_CONTENT_BYTES);
                let bytes = file.complete_bytes(target, MAX_FILE_CONTENT_BYTES)?;
                std::str::from_utf8(bytes).ok().map(str::to_owned)
            }
        }
    }

    fn apply_source(
        &mut self,
        command: &CommandFact,
        expanded: &CommandFact,
        parsed: &ParsedCommandArtifact,
        bindings: &mut SessionBindings,
        touched: &mut BTreeSet<String>,
        function_mutations: &mut Vec<(caushell_runner::PendingMutation, usize)>,
        capture: &mut Option<super::state_capture::StateCapture>,
        positional_state: &mut Option<super::PositionalParameterMutation>,
        visible: bool,
        resolved: &caushell_profile::ResolvedInvocationArtifact,
        target_start: usize,
    ) {
        if !visible {
            return;
        }
        let scope = super::source_state::SourceStateScope::new(
            parsed,
            command,
            self.request,
            &self.entry_cwd,
            &self.observations,
        );
        let empty_graph = caushell_graph::SessionGraph::new();
        let empty_summary = SessionSummary::new();
        // Without a history view, only bytes proved within the current source
        // scope can be recovered. Missing history is never a file-content fact.
        let session = self
            .session
            .unwrap_or_else(|| caushell_query::QuerySession::new(&empty_graph, &empty_summary));
        let body = (self.depth < 8)
            .then(|| {
                super::source_state::body(
                    session,
                    self.registry,
                    self.request,
                    resolved,
                    bindings,
                    scope.as_ref()?,
                    &self.source_scopes,
                )
            })
            .flatten()
            .filter(|text| text.len() <= 65536)
            .and_then(|text| caushell_parse::parse_command(&text, parsed.shell_kind).ok())
            .filter(|p| p.status == caushell_parse::ParseStatus::Complete);
        let Some(body) = body else {
            touched.extend(bindings.variable_names().map(str::to_owned));
            bindings.mark_shell_state_uncertain("sourced shell state is incomplete");
            *positional_state = Some(super::PositionalParameterMutation::Forget);
            return;
        };
        let projection = materialize_projected_invocation(
            &project_invocation(
                expanded,
                InvocationRuntimeContext::default().with_shell_kind(parsed.shell_kind),
            ),
            bindings,
        );
        if projection.shell_expansion_unresolved {
            touched.extend(bindings.variable_names().map(str::to_owned));
            bindings.mark_shell_state_uncertain("sourced argument expansion is incomplete");
            *positional_state = Some(super::PositionalParameterMutation::Forget);
            return;
        }
        let mut local = super::command_environment_bindings(
            bindings,
            parsed,
            &caushell_runner::ParsedCommandRef::new(usize::MAX, command.span.clone()),
        );
        let prefixed_environment = local != *bindings;
        let args = projection
            .invocation
            .args
            .iter()
            .skip(1)
            .map(|arg| SessionValue::exact_scalar(&arg.text))
            .collect::<Vec<_>>();
        let temporary_args = !args.is_empty();
        if temporary_args {
            local.replace_positional_parameters(args);
        }
        let scope = scope.unwrap();
        let mut source_scopes = self.source_scopes.clone();
        source_scopes.push(scope.clone());
        let mut child = RuntimeVariableContext {
            registry: self.registry,
            request: self.request,
            depth: self.depth + 1,
            aliases: self.aliases.clone(),
            can_prove_termination: true,
            return_paths: None,
            capture_limits: self.capture_limits.clone(),
            session: self.session,
            observations: Vec::new(),
            entry_cwd: scope.cwd(),
            source_scopes,
            sourced: true,
            work: self.work.clone(),
        };
        let mut result = child.replay(local, &body, usize::MAX, self.request.sequence_no, None);
        if prefixed_environment {
            result.bindings.mark_shell_state_uncertain(
                "sourced prefix assignment has unresolved caller-frame lifetime",
            );
        }
        if bindings.in_function_scope()
            && body.declaration_commands.iter().any(|declaration| {
                matches!(
                    declaration.kind,
                    caushell_parse::DeclarationCommandKind::Local
                        | caushell_parse::DeclarationCommandKind::Declare
                        | caushell_parse::DeclarationCommandKind::Typeset
                )
            })
        {
            result.bindings.mark_shell_state_uncertain(
                "sourced local declaration has unresolved caller-frame lifetime",
            );
        }
        // An unproved branch may execute or retain the entry state. Do not
        // install its definitions as unconditional caller facts.
        let successful_branch = caushell_parse::command_success_required_before(
            &parsed.raw_command,
            command.span.start_byte,
            target_start,
        );
        if command.conditional_execution && !successful_branch {
            if let (Some(parent), Some(child)) = (capture.as_mut(), result.state_capture.take()) {
                parent.incomplete.extend(child.incomplete);
                parent.merge(
                    child
                        .observations
                        .into_iter()
                        .filter_map(|mut observation| {
                            if temporary_args
                                && observation.kind == caushell_types::SafetyStateKind::Positionals
                            {
                                return None;
                            }
                            observation.source_end = command.span.end_byte;
                            Some(observation)
                        }),
                );
            }
            touched.extend(bindings.variable_names().map(str::to_owned));
            touched.extend(result.assigned);
            touched.extend(result.touched);
            if result.bindings.shell_state_uncertainty().is_some()
                && !result.bindings.shell_state_join_only()
            {
                bindings.mark_shell_state_uncertain(
                    "conditional source has incomplete shell-state effects",
                );
            } else {
                bindings.mark_shell_state_join("conditional sourced shell state");
            }
            *positional_state = Some(super::PositionalParameterMutation::Forget);
            return;
        }
        touched.extend(result.assigned);
        touched.extend(result.touched);
        if temporary_args {
            if bindings.positional_parameters_are_complete() {
                result.bindings.replace_positional_parameters(
                    bindings.positional_parameters().iter().cloned(),
                );
            } else {
                result.bindings.forget_positional_parameters();
            }
        } else if result.positional_state.is_some() {
            *positional_state = result.positional_state;
        }
        if let (Some(parent), Some(child)) = (capture.as_mut(), result.state_capture.take()) {
            parent.incomplete.extend(child.incomplete);
            parent.merge(
                child
                    .observations
                    .into_iter()
                    .filter_map(|mut observation| {
                        if temporary_args
                            && observation.kind == caushell_types::SafetyStateKind::Positionals
                        {
                            return None;
                        }
                        observation.source_end = command.span.end_byte;
                        Some(observation)
                    }),
            );
        }
        function_mutations.extend(
            result
                .function_mutations
                .into_iter()
                .map(|(mutation, _)| (mutation, command.span.start_byte)),
        );
        self.aliases = result
            .bindings
            .alias_bindings()
            .map(|binding| (binding.name.clone(), binding.clone()))
            .collect();
        *bindings = result.bindings;
    }

    fn is_runtime_candidate(
        &self,
        command: &CommandFact,
        parsed: &ParsedCommandArtifact,
        bindings: &SessionBindings,
    ) -> bool {
        command.command_name.as_deref().is_none_or(|name| {
            name.contains('$')
                || name.contains('`')
                || self.registry.may_write_runtime_variable(name)
                || self.registry.may_terminate_shell(name)
                || self.registry.lookup(name).profile.is_some_and(|profile| {
                    profile.forms.iter().flat_map(|f| &f.effects).any(|e| {
                        matches!(
                            e.kind,
                            caushell_profile::EffectKind::SourceScriptIntoCurrentShell
                                | caushell_profile::EffectKind::ReturnFromShellScope
                                | caushell_profile::EffectKind::SetCurrentWorkingDirectory
                        )
                    })
                })
                || self.aliases.contains_key(name)
                || bindings.function_binding(name).is_some()
                || !super::alias_assignments(command).is_empty()
                || (self.capture_limits.is_some() && !super::unalias_names(command).is_empty())
                || parsed.function_definitions.iter().any(|f| f.name == name)
        })
    }

    fn replay(
        &mut self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
        candidates: Option<&TopLevelRuntimeCandidates>,
    ) -> RuntimeVariableOverlay {
        let locals = super::shell_evaluation::numeric_loop_locals(
            self.registry,
            self.request,
            parsed,
            &bindings,
            end,
        );
        self.replay_events(bindings, parsed, end, observed_at, &locals, candidates)
    }

    fn replay_events(
        &mut self,
        bindings: SessionBindings,
        parsed: &ParsedCommandArtifact,
        end: usize,
        observed_at: CommandSequenceNo,
        loop_locals: &BTreeMap<usize, Vec<&str>>,
        candidates: Option<&TopLevelRuntimeCandidates>,
    ) -> RuntimeVariableOverlay {
        let mut bindings = bindings;
        if self.sourced {
            let cost = parsed
                .commands
                .len()
                .saturating_add(parsed.function_definitions.len())
                .max(1);
            if cost > self.work.get() {
                bindings.mark_shell_state_uncertain("sourced state replay budget exceeded");
                return apply_variable_overlay(
                    bindings,
                    parsed,
                    0,
                    observed_at,
                    None,
                    None,
                    self.capture_limits.clone(),
                );
            }
            self.work.set(self.work.get() - cost);
        }
        let is_candidate =
            |command: &CommandFact| self.is_runtime_candidate(command, parsed, &bindings);
        let candidate = self.sourced
            || match candidates {
                Some(index) => index.any_before(&parsed.commands, end, is_candidate),
                None => parsed
                    .commands
                    .iter()
                    .any(|command| command.span.end_byte <= end && is_candidate(command)),
            };
        let context = OverlayContext {
            registry: self.registry,
            request: self.request,
            filesystem: candidates.and_then(|index| index.filesystem.as_ref()),
            loop_locals,
        };
        let captures = context.filesystem.is_some()
            && parsed.assignment_commands.iter().flat_map(|c| &c.assignments)
                .chain(parsed.declaration_commands.iter().flat_map(|c| &c.assignments))
                .any(|a| a.span.end_byte <= end && !a.value.command_substitutions.is_empty());
        if !candidate && !captures {
            // Static state effects still need the same ordered result for
            // persistence and for propagation through a called function.
            return apply_variable_overlay(
                bindings,
                parsed,
                end,
                observed_at,
                Some(context),
                None,
                self.capture_limits.clone(),
            );
        }
        let capture_limits = self.capture_limits.clone();
        let mut result = apply_variable_overlay(
            bindings,
            parsed,
            end,
            observed_at,
            Some(context),
            Some(self),
            capture_limits,
        );
        if let Some(returned) = self.return_paths.take() {
            let before = result.bindings.clone();
            result.bindings.join_control_path(&returned, observed_at);
            if before.positional_parameters_are_complete()
                != result.bindings.positional_parameters_are_complete()
                || before.positional_parameters() != result.bindings.positional_parameters()
            {
                result.positional_state = Some(super::PositionalParameterMutation::Forget);
            }
            if let Some(capture) = result.state_capture.as_mut() {
                for name in result
                    .bindings
                    .variable_names()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
                {
                    capture.variable(
                        &before,
                        &result.bindings,
                        &name,
                        end.min(parsed.raw_command.len()),
                    );
                }
            }
        }
        result
    }

    pub(super) fn apply_command(
        &mut self,
        command: &CommandFact,
        parsed: &ParsedCommandArtifact,
        target_start: usize,
        bindings: &mut SessionBindings,
        touched: &mut BTreeSet<String>,
        function_mutations: &mut Vec<(caushell_runner::PendingMutation, usize)>,
        capture: &mut Option<super::state_capture::StateCapture>,
        positional_state: &mut Option<super::PositionalParameterMutation>,
    ) -> Option<(usize, usize)> {
        // A pipeline/background shell cannot write the caller's variables.
        // A (...) write is visible only to later commands inside that scope.
        let visible = runtime_write_visible(command, parsed, target_start);
        let (expanded, _) = expand_alias_chain(command, self.request.shell_kind, &self.aliases, 8);
        let expanded = caushell_profile::materialize_structured_command(&expanded, bindings)
            .unwrap_or(expanded);
        let old_aliases = capture.as_ref().map(|_| self.aliases.clone());
        apply_alias_command(&mut self.aliases, command, self.request.sequence_no);
        if visible && let (Some(capture), Some(old)) = (capture.as_mut(), old_aliases) {
            let names: BTreeSet<_> = old.keys().chain(self.aliases.keys()).collect();
            for name in names {
                if old.get(name) == self.aliases.get(name) {
                    continue;
                }
                if let Some(binding) = old.get(name) {
                    capture.observe(
                        caushell_types::SafetyStateKind::Alias,
                        name,
                        caushell_types::SafetyStateValue::Definition {
                            body: binding.body.clone(),
                            uncertainty: None,
                        },
                        command.span.start_byte,
                    );
                }
                let value = self.aliases.get(name).map_or(
                    caushell_types::SafetyStateValue::Absent,
                    |binding| caushell_types::SafetyStateValue::Definition {
                        body: binding.body.clone(),
                        uncertainty: None,
                    },
                );
                capture.observe(
                    caushell_types::SafetyStateKind::Alias,
                    name,
                    value,
                    command.span.end_byte,
                );
            }
        }
        if visible {
            let removed = bindings
                .alias_bindings()
                .filter(|b| !self.aliases.contains_key(&b.name))
                .map(|b| b.name.clone())
                .collect::<Vec<_>>();
            for name in removed {
                bindings.unset_alias(&name);
            }
            for binding in self.aliases.values() {
                bindings.upsert_alias_binding(binding.clone());
            }
        }
        let name = expanded
            .command_name
            .as_deref()
            .and_then(|name| {
                if expanded.command_name_runtime_data {
                    Some(name.to_owned())
                } else {
                    materialize_command_name(name, bindings)
                }
            })
            .or_else(|| expanded.command_name.clone());
        let result = resolve_invocation_artifact_with_bindings(
            self.registry,
            &expanded,
            InvocationRuntimeContext::default().with_shell_kind(parsed.shell_kind),
            bindings,
        );
        self.observations.push((result.clone(), bindings.clone()));
        if let ResolveInvocationArtifactResult::Resolved(resolved) = &result
            && resolved
                .bound
                .effects
                .iter()
                .any(|e| e.kind == caushell_profile::EffectKind::SourceScriptIntoCurrentShell)
        {
            self.apply_source(
                command,
                &expanded,
                parsed,
                bindings,
                touched,
                function_mutations,
                capture,
                positional_state,
                visible,
                resolved,
                target_start,
            );
            self.can_prove_termination = false;
            return None;
        }
        if let Some(function) = name
            .as_ref()
            .and_then(|n| bindings.function_binding(n))
            .cloned()
        {
            if function.uncertainty.is_some() {
                self.can_prove_termination = false;
                if visible {
                    for variable in bindings
                        .variable_names()
                        .map(str::to_string)
                        .collect::<BTreeSet<_>>()
                    {
                        touched.insert(variable.clone());
                        bindings
                            .insert_opaque_dynamic(&variable, "uncertain function runtime effects");
                    }
                    bindings.mark_shell_state_uncertain("uncertain function runtime effects");
                }
                return None;
            }
            // The normal execution frontier enforces expansion limits and
            // contributes approval evidence. The overlay must also be bounded.
            if self.depth >= 8 {
                // Never retain exact values past this bounded replay. The
                // execution frontier separately enforces its policy budget.
                let names = bindings
                    .variable_names()
                    .map(str::to_string)
                    .collect::<Vec<_>>();
                for name in names {
                    touched.insert(name.clone());
                    bindings.insert_opaque_dynamic(&name, "variable effect replay depth exceeded");
                }
                bindings.mark_shell_state_uncertain("variable effect replay depth exceeded");
                return None;
            }
            let Ok(body) = caushell_parse::parse_command(&function.body, self.request.shell_kind)
            else {
                return None;
            };
            let projection = materialize_projected_invocation(
                &project_invocation(
                    &expanded,
                    InvocationRuntimeContext::default().with_shell_kind(parsed.shell_kind),
                ),
                bindings,
            );
            let environment = super::command_environment_bindings(
                bindings,
                parsed,
                &caushell_runner::ParsedCommandRef::new(usize::MAX, command.span.clone()),
            );
            let local = super::function_call_bindings(&environment, &projection);
            let call_scope = super::source_state::SourceStateScope::new(
                parsed,
                command,
                self.request,
                &self.entry_cwd,
                &self.observations,
            );
            let mut source_scopes = self.source_scopes.clone();
            if let Some(scope) = &call_scope {
                source_scopes.push(scope.clone());
            }
            let mut child = RuntimeVariableContext {
                registry: self.registry,
                request: self.request,
                depth: self.depth + 1,
                aliases: self.aliases.clone(),
                can_prove_termination: true,
                return_paths: None,
                capture_limits: self.capture_limits.clone(),
                session: self.session,
                observations: Vec::new(),
                entry_cwd: call_scope
                    .map_or(caushell_runner::EffectiveCwd::Unknown, |scope| scope.cwd()),
                source_scopes,
                sourced: self.sourced,
                work: self.work.clone(),
            };
            let mut result = child.replay(local, &body, usize::MAX, self.request.sequence_no, None);
            if visible && let Some(reason) = result.bindings.shell_state_uncertainty() {
                if result.bindings.shell_state_join_only() {
                    bindings.mark_shell_state_join(reason);
                } else {
                    bindings.mark_shell_state_uncertain(reason);
                }
            }
            if visible {
                let before: BTreeMap<_, _> = bindings
                    .retained_alias_bindings()
                    .map(|binding| (binding.name.clone(), binding.clone()))
                    .collect();
                let after: BTreeMap<_, _> = result
                    .bindings
                    .retained_alias_bindings()
                    .map(|binding| (binding.name.clone(), binding.clone()))
                    .collect();
                if before != after && command.conditional_execution {
                    bindings.mark_shell_state_uncertain("conditional alias state effect");
                } else {
                    for name in before.keys().filter(|name| !after.contains_key(*name)) {
                        bindings.unset_alias(name);
                    }
                    for binding in after.values() {
                        bindings.upsert_alias_binding(binding.clone());
                    }
                    self.aliases = after;
                }
            }
            if visible
                && let (Some(capture), Some(child_capture)) =
                    (capture.as_mut(), result.state_capture.take())
            {
                capture.incomplete.extend(child_capture.incomplete);
                capture.merge(child_capture.observations.into_iter().filter_map(
                    |mut observation| {
                        use caushell_types::SafetyStateKind as K;
                        let escapes = match observation.kind {
                            K::Variable => function_variable_escapes_in_frame(
                                &body,
                                &observation.name,
                                Some(bindings),
                            ),
                            K::Function | K::Alias => true,
                            _ => false,
                        };
                        if !escapes {
                            return None;
                        }
                        // Child source offsets are not caller offsets. Global
                        // effects become possible after this call, never before it.
                        observation.source_end = command.span.end_byte;
                        Some(observation)
                    },
                ));
            }
            let terminates = result
                .state_fences
                .iter()
                .any(|(_, end)| *end == usize::MAX);
            if visible {
                let names = result
                    .function_mutations
                    .iter()
                    .filter_map(|(mutation, _)| match mutation {
                        caushell_runner::PendingMutation::UpsertFunctionBinding { binding } => {
                            Some(binding.name.clone())
                        }
                        caushell_runner::PendingMutation::UnsetFunction { name, .. } => {
                            Some(name.clone())
                        }
                        _ => None,
                    })
                    .collect::<BTreeSet<_>>();
                for name in names {
                    let mutation = if command.conditional_execution {
                        let binding = SessionFunctionBinding::uncertain(
                            &name,
                            "conditional function state effect",
                            self.request.sequence_no,
                        );
                        bindings.upsert_function_binding(binding.clone());
                        caushell_runner::PendingMutation::UpsertFunctionBinding { binding }
                    } else if let Some(binding) = result.bindings.retained_function_binding(&name) {
                        bindings.upsert_function_binding(binding.clone());
                        caushell_runner::PendingMutation::UpsertFunctionBinding {
                            binding: binding.clone(),
                        }
                    } else {
                        bindings.unset_function(&name);
                        caushell_runner::PendingMutation::UnsetFunction {
                            name,
                            observed_at: self.request.sequence_no,
                        }
                    };
                    function_mutations.push((mutation, command.span.start_byte));
                }
            }
            result.touched.extend(result.assigned);
            for variable in result.touched.into_iter().filter(|_| visible) {
                // Plain function locals do not escape to the calling shell.
                if !function_variable_escapes_in_frame(&body, &variable, Some(bindings)) {
                    continue;
                }
                touched.insert(variable.clone());
                if command.guarded || command.control_flow_span.is_some() {
                    if matches!(
                        bindings.get(&variable).map(|b| b.value),
                        Some(SessionValue::Structured(_))
                    ) || matches!(
                        result.bindings.get(&variable).map(|b| b.value),
                        Some(SessionValue::Structured(_))
                    ) {
                        bindings.insert_structured(
                            &variable,
                            caushell_types::StructuredShellValue::Unknown {
                                reason: "conditional structured function write".into(),
                            },
                        );
                    } else {
                        bindings
                            .insert_opaque_dynamic(&variable, "conditional function runtime write");
                    }
                } else if result
                    .bindings
                    .runtime_variable_target_is_unresolved(&variable)
                {
                    bindings.insert_opaque_dynamic(&variable, "function structured variable write");
                } else if let Some(value) = result.bindings.get(&variable) {
                    match value.value {
                        SessionValue::ExactScalar(value) => {
                            bindings.insert_exact_scalar(&variable, value)
                        }
                        SessionValue::Structured(value) => {
                            super::structured_variables::insert(
                                bindings,
                                &variable,
                                SessionValue::structured(value.clone()),
                            );
                        }
                        _ => bindings.insert_opaque_dynamic(&variable, "function runtime write"),
                    }
                } else if result.bindings.variable_presence(&variable)
                    == caushell_profile::VariablePresence::Absent
                {
                    bindings.remove(&variable);
                } else {
                    bindings.insert_opaque_dynamic(&variable, "function variable state unknown");
                }
                if !command.guarded && command.control_flow_span.is_none() {
                    if result
                        .bindings
                        .runtime_variable_target_is_unresolved(&variable)
                    {
                        bindings.mark_unresolved_runtime_variable_target(&variable);
                    }
                    bindings
                        .set_variable_facts(&variable, result.bindings.variable_facts(&variable));
                }
                match result.bindings.environment_value(&variable) {
                    caushell_profile::EnvironmentValueRef::Present(_) => bindings.export(&variable),
                    caushell_profile::EnvironmentValueRef::Absent => bindings.unexport(&variable),
                    caushell_profile::EnvironmentValueRef::Unknown => {}
                }
            }
            return (self.can_prove_termination && terminates && !command.conditional_execution)
                .then(|| termination_fence(command, parsed))
                .flatten();
        }
        if visible
            && crate::passes::command_may_change_current_shell_cwd(&result, &expanded)
        {
            for name in ["PWD", "OLDPWD"] {
                if bindings.variable_presence(name) != caushell_profile::VariablePresence::Unknown
                    || bindings.get(name).is_some()
                {
                    // A change may fail and logical/physical spellings may
                    // differ. Use neither the old value nor a cwd guess.
                    touched.insert(name.into());
                    bindings.insert_opaque_dynamic(name, "shell working directory may have changed");
                }
            }
        }
        if let ResolveInvocationArtifactResult::Resolved(resolved) = &result
            && resolved
                .bound
                .effects
                .iter()
                .any(|effect| effect.kind == caushell_profile::EffectKind::ReturnFromShellScope)
        {
            // Even a conditional or invalid return cannot prove that a later
            // exit runs. Keep its continuing path and all audit invocations.
            self.can_prove_termination = false;
            // A top-level return can fail fatally on argv errors. Its later
            // assignments are not guaranteed to run either. Join this replay
            // frame's prefix without turning it into a caller-exit proof.
            if visible {
                if let Some(paths) = self.return_paths.as_mut() {
                    paths.join_control_path(bindings, self.request.sequence_no);
                } else {
                    self.return_paths = Some(bindings.clone());
                }
            }
            return None;
        }
        let Some(name) = name else {
            self.can_prove_termination = false;
            return None;
        };
        if self.sourced
            && match &result {
                ResolveInvocationArtifactResult::Resolved(resolved) => {
                    resolved.bound.effects.iter().any(|effect| {
                        matches!(
                            effect.kind,
                            caushell_profile::EffectKind::ExecutePayload
                                | caushell_profile::EffectKind::LoadInProcessCode
                        )
                    })
                }
                _ => true,
            }
        {
            touched.extend(bindings.variable_names().map(str::to_owned));
            bindings
                .mark_shell_state_uncertain("sourced command has unresolved shell-state effects");
        }
        if self.depth > 0 {
            // An unmodeled invocation can return from the function before a
            // later terminator. Opaque payload execution can change control
            // flow too. Do not infer caller termination through this gap.
            let profile = self.registry.lookup(&name).profile;
            if profile.is_none_or(|p| {
                p.forms
                    .iter()
                    .flat_map(|f| &f.effects)
                    .chain(p.modifiers.iter().flat_map(|m| &m.effects))
                    .any(|e| {
                        matches!(
                            e.kind,
                            caushell_profile::EffectKind::ExecutePayload
                                | caushell_profile::EffectKind::SourceScriptIntoCurrentShell
                        )
                    })
            }) {
                self.can_prove_termination = false;
            }
        }
        if !self.registry.may_write_runtime_variable(&name)
            && !self.registry.may_terminate_shell(&name)
        {
            return None;
        }
        let ResolveInvocationArtifactResult::Resolved(resolved) = result else {
            return None;
        };
        let terminates =
            self.can_prove_termination && resolved.bound.definitely_terminates_current_shell();
        let writes = runtime_variable_writes(&resolved.bound);
        if visible
            && !writes.unresolved
            && caushell_parse::command_success_required_before(
                &parsed.raw_command,
                command.span.start_byte,
                target_start,
            )
            && let Some(next) = self.read_bindings(command, &expanded, parsed, bindings, &resolved)
        {
            touched.extend(next.1);
            *bindings = next.0;
            return None;
        }
        if visible && writes.unresolved {
            super::variable_facts::invalidate_all(bindings, touched);
        }
        for variable in writes.names.into_iter().filter(|_| visible) {
            let target = caushell_profile::shell_write_target(
                bindings,
                caushell_types::ShellReferenceTarget::Variable {
                    name: variable.clone(),
                },
            );
            match target {
                Ok(target) => {
                    let target = caushell_profile::reference_name(&target)
                        .unwrap()
                        .to_owned();
                    touched.insert(target.clone());
                    bindings
                        .insert_opaque_dynamic(&target, "runtime variable write (possibly unset)");
                }
                Err(reason) => {
                    touched.extend(bindings.variable_names().map(str::to_owned));
                    bindings.mark_shell_state_uncertain(reason);
                }
            }
        }
        (terminates && !command.conditional_execution)
            .then(|| termination_fence(command, parsed))
            .flatten()
    }

    fn read_bindings(
        &self,
        command: &CommandFact,
        expanded: &CommandFact,
        parsed: &ParsedCommandArtifact,
        bindings: &SessionBindings,
        resolved: &caushell_profile::ResolvedInvocationArtifact,
    ) -> Option<(SessionBindings, BTreeSet<String>)> {
        if !resolved.bound.effects.iter().any(|e| {
            e.runtime_input_binding == Some(caushell_profile::RuntimeInputBinding::ShellRead)
        }) {
            return None;
        }
        let scope = super::source_state::SourceStateScope::new(
            parsed,
            command,
            self.request,
            &self.entry_cwd,
            &self.observations,
        )?;
        let graph = caushell_graph::SessionGraph::new();
        let summary = SessionSummary::new();
        let session = self
            .session
            .unwrap_or_else(|| caushell_query::QuerySession::new(&graph, &summary));
        let input = super::source_state::read_input(
            session,
            self.registry,
            self.request,
            bindings,
            &scope,
            &self.source_scopes,
        )?;
        let environment = super::command_environment_bindings(
            bindings,
            parsed,
            &caushell_runner::ParsedCommandRef::new(usize::MAX, command.span.clone()),
        );
        let projection = materialize_projected_invocation(
            &project_invocation(
                expanded,
                InvocationRuntimeContext::default().with_shell_kind(parsed.shell_kind),
            ),
            &environment,
        );
        if projection.shell_expansion_unresolved {
            return None;
        }
        let args = projection
            .invocation
            .args
            .iter()
            .map(|a| a.text.clone())
            .collect::<Vec<_>>();
        let decoded = caushell_profile::decode_shell_read(
            &resolved.bound,
            &args,
            &environment,
            input.as_bytes(),
        )?;
        if !decoded.terminated {
            return None;
        }
        let declared = runtime_variable_writes(&resolved.bound)
            .names
            .into_iter()
            .collect::<BTreeSet<_>>();
        if decoded
            .assignments
            .iter()
            .map(|(n, _)| n.clone())
            .collect::<BTreeSet<_>>()
            != declared
        {
            return None;
        }
        let mut next = bindings.clone();
        let mut touched = BTreeSet::new();
        for (name, value) in decoded.assignments {
            if command.prefix_assignments.iter().any(|a| a.name == name) {
                return None;
            }
            let target = caushell_profile::shell_write_target(
                &next,
                caushell_types::ShellReferenceTarget::Variable { name },
            )
            .ok()?;
            let name = caushell_profile::reference_name(&target)?.to_owned();
            if matches!(
                next.get(&name).map(|v| v.value),
                Some(
                    SessionValue::OpaqueDynamic { .. }
                        | SessionValue::RuntimeInput { .. }
                        | SessionValue::Structured(
                            caushell_types::StructuredShellValue::Unknown { .. }
                        )
                )
            ) || next.variable_facts(&name).scalar_shape.is_some()
                || next.variable_facts(&name).element_shape.is_some()
            {
                return None;
            }
            if matches!(value, SessionValue::Structured(_)) {
                if !matches!(
                    target,
                    caushell_types::ShellReferenceTarget::Variable { .. }
                ) || matches!(
                    next.get(&name).map(|b| b.value),
                    Some(SessionValue::Structured(
                        caushell_types::StructuredShellValue::AssociativeArray { .. }
                    ))
                ) {
                    return None;
                }
                super::structured_variables::insert(&mut next, &name, value);
            } else {
                super::structured_variables::write(&mut next, target, value, false).ok()?;
            }
            touched.insert(name);
        }
        Some((next, touched))
    }
}

fn termination_fence(
    command: &CommandFact,
    parsed: &ParsedCommandArtifact,
) -> Option<(usize, usize)> {
    // Redirection setup can fail before the terminating builtin/function runs.
    // Keep the continuing path; do not use a hypothetical exit to hide later writes.
    if parsed.redirections.iter().any(|r| {
        r.top_level_span.start_byte <= command.span.start_byte
            && r.top_level_span.end_byte >= command.span.end_byte
    }) {
        return None;
    }
    Some((
        command.span.end_byte,
        command
            .shell_scope_span
            .as_ref()
            .map_or(usize::MAX, |s| s.end_byte),
    ))
}

pub(crate) fn runtime_write_visible(
    command: &CommandFact,
    parsed: &ParsedCommandArtifact,
    target_start: usize,
) -> bool {
    let same_pipeline_shell = parsed
        .commands
        .iter()
        .find(|c| c.span.start_byte == target_start)
        .is_some_and(|target| {
            target.in_pipeline
                && target.pipeline_span == command.pipeline_span
                && target.pipeline_position == command.pipeline_position
        });
    !((command.in_pipeline && !same_pipeline_shell)
        || command.terminator == Some(StatementTerminator::Background)
        || command
            .shell_scope_span
            .as_ref()
            .is_some_and(|s| target_start < s.start_byte || target_start >= s.end_byte)
        || command
            .subshell_span
            .as_ref()
            .is_some_and(|s| target_start < s.start_byte || target_start >= s.end_byte))
}

pub(crate) fn has_nameref_declaration(body: &ParsedCommandArtifact) -> bool {
    body.declaration_commands
        .iter()
        .any(declaration_uses_nameref)
}

pub(crate) fn declaration_uses_nameref(d: &caushell_parse::DeclarationCommandFact) -> bool {
    matches!(
        d.kind,
        caushell_parse::DeclarationCommandKind::Declare
            | caushell_parse::DeclarationCommandKind::Typeset
            | caushell_parse::DeclarationCommandKind::Local
    ) && d.options.iter().any(|o| {
        (o.starts_with('-') || o.starts_with('+')) && !o.starts_with("--") && o[1..].contains('n')
    })
}

pub(crate) fn function_variable_escapes(body: &ParsedCommandArtifact, variable: &str) -> bool {
    function_variable_escapes_in_frame(body, variable, None)
}

pub(crate) fn function_variable_escapes_in_frame(
    body: &ParsedCommandArtifact,
    variable: &str,
    bindings: Option<&SessionBindings>,
) -> bool {
    !body.declaration_commands.iter().any(|d| {
        matches!(
            d.kind,
            caushell_parse::DeclarationCommandKind::Local
                | caushell_parse::DeclarationCommandKind::Declare
                | caushell_parse::DeclarationCommandKind::Typeset
        ) && d.unconditional_current_shell
            && !super::variable_facts::declaration_prints_only(d)
            && bindings.is_none_or(|b| !super::variable_facts::declaration_has_shadow(d, b))
            && !body.function_definitions.iter().any(|f| {
                f.name == super::variable_facts::declaration_name(d)
                    && f.span.start_byte < d.span.start_byte
            })
            && !d
                .options
                .iter()
                .any(|o| o.starts_with('-') && o[1..].contains('g'))
            && (d.names.iter().any(|name| name == variable)
                || d.assignments.iter().any(|a| a.name == variable))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use caushell_types::*;

    #[test]
    fn candidate_prefix_uses_earliest_end_and_reuses_empty_results() {
        let mut parsed =
            caushell_parse::parse_command("echo a; read x; read y", ShellKind::Bash).unwrap();
        let first = parsed.commands[1].span.end_byte;
        parsed.commands.reverse();
        let candidates = TopLevelRuntimeCandidates::default();
        assert!(!candidates.any_before(&parsed.commands, first - 1, |cmd| {
            cmd.command_name.as_deref() == Some("read")
        }));
        assert!(candidates.any_before(&parsed.commands, first, |_| unreachable!()));
        assert!(!candidates.any_before(&parsed.commands, 0, |_| unreachable!()));

        let empty = TopLevelRuntimeCandidates::default();
        assert!(!empty.any_before(&parsed.commands, 0, |_| false));
        assert!(!empty.any_before(&parsed.commands, usize::MAX, |_| unreachable!()));
    }

    #[test]
    fn shared_candidates_preserve_bindings_in_both_replays() {
        let registry = ProfileRegistry::built_in().unwrap();
        let graph = caushell_graph::SessionGraph::new();
        let summary = SessionSummary::new();
        let session = caushell_query::QuerySession::new(&graph, &summary);
        let mut request = CheckRequest {
            session_id: SessionId::new("prefix-bindings"),
            sequence_no: CommandSequenceNo::new(2),
            command: String::new(),
            shell_state_before: ShellStateSnapshot::new("/tmp/project"),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
            },
            home: None,
            workspace_root: Some("/tmp/project".into()),
        };
        for command in [
            "x=before; echo ok; x=after; echo done",
            "x=before; read x; echo done",
            "x=before; capture x; echo done",
            "x=before; update; echo done",
            "x=before; exit; x=after; echo done",
        ] {
            request.command = command.into();
            let parsed = caushell_parse::parse_command(command, request.shell_kind).unwrap();
            let mut base = request_variable_bindings(&summary, &request);
            base.upsert_alias_binding(SessionAliasBinding::new(
                "capture",
                "read",
                CommandSequenceNo(1),
            ));
            base.upsert_function_binding(SessionFunctionBinding::new(
                "update",
                "x=after",
                CommandSequenceNo(1),
            ));
            let index = TopLevelRuntimeCandidates::default();
            for view in [Some(session), None] {
                for cmd in &parsed.commands {
                    let end = cmd.span.start_byte;
                    let expected = runtime_context(&registry, &request, &base, None, view)
                        .replay(base.clone(), &parsed, end, request.sequence_no, None)
                        .bindings;
                    let actual = index.bindings_before_span(
                        &registry,
                        &request,
                        base.clone(),
                        &parsed,
                        end,
                        view,
                    );
                    assert_eq!(actual, expected, "{command} at {end}");
                }
            }
        }
    }

    #[test]
    fn generic_termination_effect_fences_state_without_command_name_cases() {
        let registry = ProfileRegistry::built_in().unwrap();
        let mut profile = registry.lookup("exit").profile.unwrap().clone();
        profile.identity.canonical_name = caushell_profile::CommandName::new("finish_shell");
        let registry = ProfileRegistry::from_profiles(vec![profile]).unwrap();
        assert!(registry.may_terminate_shell("finish_shell"));
        assert!(!registry.may_terminate_shell("exit"));
        let request = CheckRequest {
            session_id: SessionId::new("generic-termination"),
            sequence_no: CommandSequenceNo::new(1),
            command: "target=/opt/shared/file; finish_shell; target=cache/file".into(),
            shell_state_before: ShellStateSnapshot::new("/tmp/project"),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
            },
            home: None,
            workspace_root: Some("/tmp/project".into()),
        };
        let parsed = caushell_parse::parse_command(&request.command, request.shell_kind).unwrap();
        let overlay = runtime_variable_overlay(
            &registry,
            &request,
            SessionBindings::new(),
            &parsed,
            usize::MAX,
            request.sequence_no,
        );
        assert!(
            overlay
                .state_fences
                .iter()
                .any(|(_, end)| *end == usize::MAX)
        );
        assert_eq!(
            overlay.bindings.get("target").unwrap().value,
            &SessionValue::exact_scalar("/opt/shared/file")
        );
    }

    #[test]
    fn effect_replay_works_for_an_arbitrary_registered_writer() {
        let built_in = ProfileRegistry::built_in().unwrap();
        let mut writer = built_in.lookup("read").profile.unwrap().clone();
        writer.identity.canonical_name = caushell_profile::CommandName::new("capture_value");
        writer.identity.aliases.clear();
        let registry = ProfileRegistry::from_profiles(vec![writer]).unwrap();
        assert!(registry.may_write_runtime_variable("capture_value"));
        assert!(!registry.may_write_runtime_variable("wait"));
        let request = CheckRequest {
            session_id: SessionId::new("effect-replay"),
            sequence_no: CommandSequenceNo::new(1),
            command: "x=cache/old; y=cache/keep; capture_value x".into(),
            shell_state_before: ShellStateSnapshot::new("/tmp/project"),
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
            },
            home: None,
            workspace_root: Some("/tmp/project".into()),
        };
        let parsed = caushell_parse::parse_command(&request.command, request.shell_kind).unwrap();
        let overlay = runtime_variable_overlay(
            &registry,
            &request,
            SessionBindings::new(),
            &parsed,
            usize::MAX,
            request.sequence_no,
        );
        assert_eq!(overlay.touched.into_iter().collect::<Vec<_>>(), ["x"]);
        assert!(matches!(
            overlay.bindings.get("x").unwrap().value,
            SessionValue::OpaqueDynamic { .. }
        ));
        assert_eq!(
            overlay.bindings.get("y").unwrap().value,
            &SessionValue::exact_scalar("cache/keep")
        );
    }
}
