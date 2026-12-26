use std::collections::{BTreeMap, BTreeSet};

use caushell_graph::NodeId;
use caushell_parse::{CommandFact, ParsedCommandArtifact, SourceSpan, StatementTerminator};
use caushell_profile::{
    BoundArgumentMaterialization, BoundInvocation, BoundValue, DispatchWorkingDirectory,
    EffectKind, EffectTarget, PathPurpose, PathRole, ResolveInvocationArtifactResult, SemanticType,
};
use caushell_runner::{
    CwdPathContext, EffectiveCwd, ExecutionUnitOriginKind, ExecutionUnitOriginLocator,
    ExecutionUnitResolveRecord, NestedPayloadParentRef, NestedPayloadResolution, RunnerContext,
    SessionTransformPass, SessionView, ShellSourceCwdAnchor,
};

use crate::path::{normalize_shell_path, project_path_at_cwd};
use crate::support::source_node_id_for_command;
use caushell_types::PathResolution;

pub struct ComputeEffectiveCwdPass;

impl SessionTransformPass for ComputeEffectiveCwdPass {
    fn name(&self) -> &'static str {
        "compute_effective_cwd"
    }

    fn run(&self, _session: SessionView<'_>, ctx: &mut RunnerContext) {
        let (effective_cwds, execution_cwd_overrides, request_exit_cwd) = {
            let records_by_node = ctx
                .execution_unit_resolve_records()
                .iter()
                .map(|record| (record.source_node_id.clone(), record))
                .collect::<BTreeMap<_, _>>();
            let function_records_by_parent =
                function_records_by_parent(ctx.execution_unit_resolve_records());
            let mut effective_cwds = BTreeMap::new();
            let mut execution_cwd_overrides = BTreeMap::new();

            let initial_cwd = initial_cwd(ctx, _session);
            let request_exit_cwd = if let Some(parsed) = ctx.parsed_command() {
                compute_request_scope_cwds(
                    ctx,
                    parsed,
                    initial_cwd,
                    &records_by_node,
                    &function_records_by_parent,
                    &mut effective_cwds,
                    &mut execution_cwd_overrides,
                )
            } else {
                EffectiveCwd::known(initial_cwd)
            };

            compute_derived_scope_cwds(
                ctx,
                initial_cwd,
                &records_by_node,
                &function_records_by_parent,
                &mut effective_cwds,
                &mut execution_cwd_overrides,
            );
            compute_shell_redirection_cwds(
                ctx,
                initial_cwd,
                &records_by_node,
                &function_records_by_parent,
                &mut effective_cwds,
                &execution_cwd_overrides,
            );
            (effective_cwds, execution_cwd_overrides, request_exit_cwd)
        };

        ctx.set_effective_cwds(effective_cwds);
        ctx.set_execution_cwd_overrides(execution_cwd_overrides);
        ctx.set_request_exit_cwd(request_exit_cwd);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CwdState {
    known: BTreeSet<String>,
    roots: BTreeSet<String>,
    unknown: bool,
}

impl CwdState {
    fn empty() -> Self {
        Self {
            known: BTreeSet::new(),
            roots: BTreeSet::new(),
            unknown: false,
        }
    }

    fn known(cwd: impl Into<String>) -> Self {
        Self {
            known: BTreeSet::from([cwd.into()]),
            roots: BTreeSet::new(),
            unknown: false,
        }
    }

    fn unknown() -> Self {
        Self {
            known: BTreeSet::new(),
            roots: BTreeSet::new(),
            unknown: true,
        }
    }

    fn add_known(&mut self, cwd: impl Into<String>) {
        self.known.insert(cwd.into());
    }

    fn add_unknown(&mut self) {
        self.unknown = true;
    }

    fn is_empty(&self) -> bool {
        self.known.is_empty() && self.roots.is_empty() && !self.unknown
    }

    fn merge(&mut self, other: &Self) {
        self.known.extend(other.known.iter().cloned());
        self.roots.extend(other.roots.iter().cloned());
        self.unknown |= other.unknown;
    }

    fn merged(&self, other: &Self) -> Self {
        let mut merged = self.clone();
        merged.merge(other);
        merged
    }

    fn to_effective(&self) -> EffectiveCwd {
        EffectiveCwd::with_bounds(
            self.known.iter().cloned(),
            self.roots.iter().cloned(),
            self.unknown,
        )
    }

    fn add_resolution(&mut self, resolution: PathResolution) {
        if let Some(path) = resolution.concrete_path() {
            self.add_known(path);
        } else if let PathResolution::BoundedPathSet { roots, may_escape } = resolution {
            self.unknown |= may_escape || roots.is_empty();
            self.roots.extend(roots);
        } else {
            self.add_unknown();
        }
    }
}

impl From<&EffectiveCwd> for CwdState {
    fn from(value: &EffectiveCwd) -> Self {
        let mut state = CwdState::empty();
        if value.is_unreachable() {
            return state;
        }
        for cwd in value.known_cwds() {
            state.add_known(cwd.to_string());
        }
        state.roots.extend(value.bounded_roots().iter().cloned());
        if value.has_unknown() {
            state.add_unknown();
        }
        state
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CwdScopeKind {
    Subshell,
    ControlFlow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CwdScopeId {
    kind: CwdScopeKind,
    span: SourceSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveCwdScope {
    id: CwdScopeId,
    outer_state: CwdState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandConnector {
    Sequence,
    And,
    Or,
    Background,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CwdUpdate {
    success: CwdState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CwdOutcome {
    success: CwdState,
    failure: CwdState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScopedCwdState {
    cwd: CwdState,
    active_scopes: Vec<ActiveCwdScope>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScopedCwdOutcome {
    success: Vec<ScopedCwdState>,
    failure: Vec<ScopedCwdState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CwdFlow {
    entry: Vec<ScopedCwdState>,
    list_entry: Vec<ScopedCwdState>,
    list_success: Vec<ScopedCwdState>,
    list_failure: Vec<ScopedCwdState>,
    prev_connector: Option<CommandConnector>,
}

impl CwdFlow {
    fn new(cwd: CwdState) -> Self {
        Self {
            entry: scoped_states_from_cwd(cwd),
            list_entry: Vec::new(),
            list_success: Vec::new(),
            list_failure: Vec::new(),
            prev_connector: None,
        }
    }

    fn prepare_command(&mut self, command: &CommandFact) -> Vec<ScopedCwdState> {
        let mut states = match self.prev_connector {
            Some(CommandConnector::And) => self.list_success.clone(),
            Some(CommandConnector::Or) => self.list_failure.clone(),
            Some(CommandConnector::Sequence) | Some(CommandConnector::Background) => {
                unreachable!("sequence and background connectors terminate the active list")
            }
            None => {
                self.list_entry = self.entry.clone();
                self.entry.clone()
            }
        };

        for state in &mut states {
            close_completed_scopes(
                &mut state.cwd,
                &mut state.active_scopes,
                command.span.start_byte,
            );
            open_command_scopes(command, &mut state.cwd, &mut state.active_scopes);
        }

        normalize_scoped_states(states)
    }

    fn record_outcome(&mut self, outcome: ScopedCwdOutcome, connector: CommandConnector) {
        match self.prev_connector {
            Some(CommandConnector::And) => {
                self.list_success = outcome.success;
                merge_scoped_states_into(&mut self.list_failure, outcome.failure);
            }
            Some(CommandConnector::Or) => {
                merge_scoped_states_into(&mut self.list_success, outcome.success);
                self.list_failure = outcome.failure;
            }
            Some(CommandConnector::Sequence) | Some(CommandConnector::Background) => {
                unreachable!("sequence and background connectors terminate the active list")
            }
            None => {
                self.list_success = outcome.success;
                self.list_failure = outcome.failure;
            }
        }

        match connector {
            CommandConnector::And | CommandConnector::Or => {
                self.prev_connector = Some(connector);
            }
            CommandConnector::Sequence => {
                self.entry = merged_scoped_states(&self.list_success, &self.list_failure);
                self.clear_active_list();
            }
            CommandConnector::Background => {
                self.entry = self.list_entry.clone();
                self.clear_active_list();
            }
        }
    }

    fn finish(self) -> Vec<ScopedCwdState> {
        if self.prev_connector.is_some() {
            return merged_scoped_states(&self.list_success, &self.list_failure);
        }

        self.entry
    }

    fn finish_closed(self) -> Vec<ScopedCwdState> {
        let mut states = self.finish();
        for state in &mut states {
            close_all_scopes(&mut state.cwd, &mut state.active_scopes);
        }
        normalize_scoped_states(states)
    }

    fn clear_active_list(&mut self) {
        self.list_entry.clear();
        self.list_success.clear();
        self.list_failure.clear();
        self.prev_connector = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ScopeKey {
    parent_execution_node_id: NodeId,
    origin_kind: ExecutionUnitOriginKind,
    origin_locator: ExecutionUnitOriginLocator,
    root_command_index: usize,
    raw_command: String,
}

fn compute_request_scope_cwds(
    ctx: &RunnerContext,
    parsed: &ParsedCommandArtifact,
    initial_cwd: &str,
    records_by_node: &BTreeMap<NodeId, &ExecutionUnitResolveRecord>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
    effective_cwds: &mut BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &mut BTreeMap<NodeId, EffectiveCwd>,
) -> EffectiveCwd {
    let mut flow = CwdFlow::new(CwdState::known(initial_cwd));
    let home = ctx.request().home.as_deref();

    for (command_index, command) in parsed.commands.iter().enumerate() {
        let source_node_id =
            source_node_id_for_command(ctx.request(), parsed, command_index, command);
        let states = flow.prepare_command(command);
        effective_cwds.insert(
            source_node_id.clone(),
            cwd_state_for_scoped_states(&states).to_effective(),
        );

        let record = records_by_node
            .get(&source_node_id)
            .copied()
            .filter(|record| record.origin_kind == ExecutionUnitOriginKind::TopLevel);
        if let Some(override_cwd) = record.and_then(|record| {
            execution_cwd_override_for_record(ctx, record, &cwd_state_for_scoped_states(&states), home)
        }) {
            execution_cwd_overrides.insert(source_node_id.clone(), override_cwd.to_effective());
        }
        let function_records = function_records_by_parent
            .get(&source_node_id)
            .map(Vec::as_slice);
        let outcome = request_command_outcome_for_scoped_states(
            ctx,
            command_index,
            command,
            record,
            function_records,
            function_records_by_parent,
            states,
            home,
        );
        flow.record_outcome(
            outcome,
            connector_after_command(parsed, command_index, command),
        );
    }

    cwd_state_for_scoped_states(&flow.finish_closed()).to_effective()
}

fn initial_cwd<'a>(ctx: &'a RunnerContext, _session: SessionView<'a>) -> &'a str {
    ctx.request().shell_state_before.cwd()
}

fn compute_derived_scope_cwds(
    ctx: &RunnerContext,
    initial_cwd: &str,
    records_by_node: &BTreeMap<NodeId, &ExecutionUnitResolveRecord>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
    effective_cwds: &mut BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &mut BTreeMap<NodeId, EffectiveCwd>,
) {
    let mut single_records = Vec::new();
    let mut grouped_records: BTreeMap<ScopeKey, Vec<&ExecutionUnitResolveRecord>> = BTreeMap::new();
    let max_depth = ctx
        .execution_unit_resolve_records()
        .iter()
        .map(|record| record.depth)
        .max()
        .unwrap_or(0);

    for record in ctx.execution_unit_resolve_records() {
        match record.origin_kind {
            ExecutionUnitOriginKind::TopLevel => {}
            ExecutionUnitOriginKind::Dispatch | ExecutionUnitOriginKind::StaticXargs => {
                single_records.push(record);
            }
            ExecutionUnitOriginKind::FunctionExpansion
            | ExecutionUnitOriginKind::NestedPayload
            | ExecutionUnitOriginKind::ShellCommandStringPayload
            | ExecutionUnitOriginKind::CommandSubstitutionBody
            | ExecutionUnitOriginKind::CommandSubstitutionMaterialization
            | ExecutionUnitOriginKind::ProcessSubstitutionBody
            | ExecutionUnitOriginKind::RecursivePayload => {
                grouped_records
                    .entry(scope_key_for_record(record))
                    .or_default()
                    .push(record);
            }
        }
    }

    single_records.sort_by(record_execution_order);
    for records in grouped_records.values_mut() {
        records.sort_by(record_execution_order);
    }

    for depth in 1..=max_depth {
        for record in single_records
            .iter()
            .copied()
            .filter(|record| record.depth == depth)
        {
            let state = base_cwd_for_record(
                ctx,
                record,
                initial_cwd,
                records_by_node,
                effective_cwds,
                execution_cwd_overrides,
                function_records_by_parent,
            );
            effective_cwds.insert(record.source_node_id.clone(), state.to_effective());
            if let Some(override_cwd) =
                execution_cwd_override_for_record(ctx, record, &state, ctx.request().home.as_deref())
            {
                execution_cwd_overrides
                    .insert(record.source_node_id.clone(), override_cwd.to_effective());
            }
        }

        for records in grouped_records
            .values()
            .filter(|records| records.first().is_some_and(|record| record.depth == depth))
        {
            let Some(first) = records.first().copied() else {
                continue;
            };
            let mut flow = CwdFlow::new(base_cwd_for_record(
                ctx,
                first,
                initial_cwd,
                records_by_node,
                effective_cwds,
                execution_cwd_overrides,
                function_records_by_parent,
            ));
            let home = ctx.request().home.as_deref();

            for record in records {
                let Some(command) = record
                    .parsed_scope
                    .commands
                    .get(record.command_ref.command_index)
                else {
                    continue;
                };
                let states = flow.prepare_command(command);
                effective_cwds.insert(
                    record.source_node_id.clone(),
                    cwd_state_for_scoped_states(&states).to_effective(),
                );
                if let Some(override_cwd) = execution_cwd_override_for_record(
                    ctx,
                    record,
                    &cwd_state_for_scoped_states(&states),
                    home,
                ) {
                    execution_cwd_overrides
                        .insert(record.source_node_id.clone(), override_cwd.to_effective());
                }
                let outcome = record_command_outcome_for_scoped_states(
                    record,
                    command,
                    states,
                    home,
                    function_records_by_parent,
                );
                flow.record_outcome(
                    outcome,
                    connector_after_command(
                        &record.parsed_scope,
                        record.command_ref.command_index,
                        command,
                    ),
                );
            }
        }
    }
}

fn scope_key_for_record(record: &ExecutionUnitResolveRecord) -> ScopeKey {
    ScopeKey {
        parent_execution_node_id: record.parent_execution_node_id.clone(),
        origin_kind: record.origin_kind,
        origin_locator: record.origin_locator.clone(),
        root_command_index: record.root_command_index,
        raw_command: record.parsed_scope.raw_command.clone(),
    }
}

fn function_records_by_parent(
    records: &[ExecutionUnitResolveRecord],
) -> BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>> {
    let mut grouped = BTreeMap::<NodeId, Vec<&ExecutionUnitResolveRecord>>::new();
    for record in records {
        if record.origin_kind == ExecutionUnitOriginKind::FunctionExpansion {
            grouped
                .entry(record.parent_execution_node_id.clone())
                .or_default()
                .push(record);
        }
    }

    for records in grouped.values_mut() {
        records.sort_by(record_execution_order);
    }

    grouped
}

fn record_execution_order(
    left: &&ExecutionUnitResolveRecord,
    right: &&ExecutionUnitResolveRecord,
) -> std::cmp::Ordering {
    left.depth
        .cmp(&right.depth)
        .then_with(|| left.root_command_index.cmp(&right.root_command_index))
        .then_with(|| {
            left.command_ref
                .span
                .start_byte
                .cmp(&right.command_ref.span.start_byte)
        })
        .then_with(|| {
            left.command_ref
                .command_index
                .cmp(&right.command_ref.command_index)
        })
        .then_with(|| left.source_node_id.0.cmp(&right.source_node_id.0))
}

fn scoped_states_from_cwd(cwd: CwdState) -> Vec<ScopedCwdState> {
    if cwd.is_empty() {
        return Vec::new();
    }

    vec![ScopedCwdState {
        cwd,
        active_scopes: Vec::new(),
    }]
}

fn normalize_scoped_states(states: Vec<ScopedCwdState>) -> Vec<ScopedCwdState> {
    let mut normalized = Vec::new();
    merge_scoped_states_into(&mut normalized, states);
    normalized
}

fn merged_scoped_states(left: &[ScopedCwdState], right: &[ScopedCwdState]) -> Vec<ScopedCwdState> {
    let mut merged = Vec::new();
    merge_scoped_states_into(&mut merged, left.iter().cloned());
    merge_scoped_states_into(&mut merged, right.iter().cloned());
    merged
}

fn merge_scoped_states_into(
    target: &mut Vec<ScopedCwdState>,
    states: impl IntoIterator<Item = ScopedCwdState>,
) {
    for state in states {
        push_scoped_state(target, state);
    }
}

fn push_scoped_state(target: &mut Vec<ScopedCwdState>, state: ScopedCwdState) {
    if state.cwd.is_empty() {
        return;
    }

    if let Some(existing) = target
        .iter_mut()
        .find(|existing| existing.active_scopes == state.active_scopes)
    {
        existing.cwd.merge(&state.cwd);
        return;
    }

    target.push(state);
}

fn cwd_state_for_scoped_states(states: &[ScopedCwdState]) -> CwdState {
    let mut cwd = CwdState::empty();
    for state in states {
        cwd.merge(&state.cwd);
    }
    cwd
}

fn scoped_outcome_from_cwd(state: &ScopedCwdState, outcome: CwdOutcome) -> ScopedCwdOutcome {
    let mut scoped = ScopedCwdOutcome::default();
    push_scoped_state(
        &mut scoped.success,
        ScopedCwdState {
            cwd: outcome.success,
            active_scopes: state.active_scopes.clone(),
        },
    );
    push_scoped_state(
        &mut scoped.failure,
        ScopedCwdState {
            cwd: outcome.failure,
            active_scopes: state.active_scopes.clone(),
        },
    );
    scoped
}

fn merge_scoped_outcome_into(target: &mut ScopedCwdOutcome, outcome: ScopedCwdOutcome) {
    merge_scoped_states_into(&mut target.success, outcome.success);
    merge_scoped_states_into(&mut target.failure, outcome.failure);
}

fn compute_record_sequence_exit_state(
    records: &[&ExecutionUnitResolveRecord],
    current: CwdState,
    home: Option<&str>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdState {
    let mut flow = CwdFlow::new(current);
    let mut returned = CwdState::empty();

    for record in records {
        let Some(command) = record
            .parsed_scope
            .commands
            .get(record.command_ref.command_index)
        else {
            continue;
        };

        let states = flow.prepare_command(command);
        if has_scope_return(record) {
            returned.merge(&returned_cwd(&states));
        }
        let outcome = record_command_outcome_for_scoped_states(
            record,
            command,
            states,
            home,
            function_records_by_parent,
        );
        flow.record_outcome(
            outcome,
            connector_after_command(
                &record.parsed_scope,
                record.command_ref.command_index,
                command,
            ),
        );
    }

    returned.merged(&cwd_state_for_scoped_states(&flow.finish_closed()))
}

fn has_scope_return(record: &ExecutionUnitResolveRecord) -> bool {
    matches!(&record.result, ResolveInvocationArtifactResult::Resolved(resolved)
        if resolved.bound.effects.iter().any(|effect| effect.kind == EffectKind::ReturnFromShellScope))
}

fn returned_cwd(states: &[ScopedCwdState]) -> CwdState {
    let mut result = CwdState::empty();
    for state in states {
        let mut state = state.clone();
        // Isolated frames restore their enclosing cwd; conditionals retain
        // both possibilities. A return never terminates a containing shell.
        close_all_scopes(&mut state.cwd, &mut state.active_scopes);
        result.merge(&state.cwd);
    }
    result
}

fn request_command_outcome_for_scoped_states(
    ctx: &RunnerContext,
    command_index: usize,
    command: &CommandFact,
    record: Option<&ExecutionUnitResolveRecord>,
    function_records: Option<&[&ExecutionUnitResolveRecord]>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
    states: Vec<ScopedCwdState>,
    home: Option<&str>,
) -> ScopedCwdOutcome {
    let mut scoped = ScopedCwdOutcome::default();

    for state in states {
        let outcome = request_command_outcome(
            ctx,
            command_index,
            command,
            record,
            function_records,
            &state.cwd,
            home,
            function_records_by_parent,
        );
        merge_scoped_outcome_into(&mut scoped, scoped_outcome_from_cwd(&state, outcome));
    }

    scoped
}

fn request_command_outcome(
    ctx: &RunnerContext,
    command_index: usize,
    command: &CommandFact,
    record: Option<&ExecutionUnitResolveRecord>,
    function_records: Option<&[&ExecutionUnitResolveRecord]>,
    current: &CwdState,
    home: Option<&str>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdOutcome {
    if current.is_empty() {
        return CwdOutcome {
            success: CwdState::empty(),
            failure: CwdState::empty(),
        };
    }

    if command_can_update_current_shell(command) {
        if let Some(function_records) = function_records {
            let exit = compute_record_sequence_exit_state(
                function_records,
                current.clone(),
                home,
                function_records_by_parent,
            );
            return CwdOutcome {
                success: exit.clone(),
                failure: exit,
            };
        }

        if let Some(record) = record {
            if sources_script_into_current_shell(record)
                && let Some(exit) = sourced_script_exit_state(
                    ctx,
                    command_index,
                    current.clone(),
                    home,
                    function_records_by_parent,
                )
            {
                return CwdOutcome {
                    success: exit.clone(),
                    failure: exit,
                };
            }
        }
    }

    record
        .map(|record| {
            record_command_outcome(record, command, current, home, function_records_by_parent)
        })
        .unwrap_or_else(|| unchanged_command_outcome(current))
}

fn record_command_outcome_for_scoped_states(
    record: &ExecutionUnitResolveRecord,
    command: &CommandFact,
    states: Vec<ScopedCwdState>,
    home: Option<&str>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> ScopedCwdOutcome {
    let mut scoped = ScopedCwdOutcome::default();

    for state in states {
        let outcome = record_command_outcome(
            record,
            command,
            &state.cwd,
            home,
            function_records_by_parent,
        );
        merge_scoped_outcome_into(&mut scoped, scoped_outcome_from_cwd(&state, outcome));
    }

    scoped
}

fn record_command_outcome(
    record: &ExecutionUnitResolveRecord,
    command: &CommandFact,
    current: &CwdState,
    home: Option<&str>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdOutcome {
    if current.is_empty() {
        return CwdOutcome {
            success: CwdState::empty(),
            failure: CwdState::empty(),
        };
    }

    if command_can_update_current_shell(command)
        && let Some(children) = function_records_by_parent.get(&record.source_node_id)
    {
        // The expansion tree is already admitted by the semantic depth budget.
        // A function shares this shell's cwd; a dispatch/subshell does not.
        let exit = compute_record_sequence_exit_state(
            children,
            current.clone(),
            home,
            function_records_by_parent,
        );
        return CwdOutcome {
            success: exit.clone(),
            failure: exit,
        };
    }

    let Some(update) = current_shell_cwd_update(record, command, current, home) else {
        return unchanged_command_outcome(current);
    };

    // Directory observations do not prove a successful chdir.
    // Redirect opening, permission changes and native lookup may still fail.
    let failure = current.clone();

    CwdOutcome {
        success: update.success,
        failure,
    }
}

fn unchanged_command_outcome(current: &CwdState) -> CwdOutcome {
    CwdOutcome {
        success: current.clone(),
        failure: current.clone(),
    }
}

fn sources_script_into_current_shell(record: &ExecutionUnitResolveRecord) -> bool {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &record.result else {
        return false;
    };

    resolved
        .bound
        .effects
        .iter()
        .any(|effect| effect.kind == EffectKind::SourceScriptIntoCurrentShell)
}

fn sourced_script_exit_state(
    ctx: &RunnerContext,
    command_index: usize,
    current: CwdState,
    home: Option<&str>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> Option<CwdState> {
    let mut next = current;
    let mut saw_sourced_payload = false;

    for nested in ctx.nested_payload_records() {
        if !matches!(
            &nested.parent_ref,
            NestedPayloadParentRef::RootCommand { command_index: nested_command_index }
                if *nested_command_index == command_index
        ) {
            continue;
        }
        let NestedPayloadResolution::Parsed { parsed, .. } = &nested.resolution else {
            continue;
        };

        let mut records = ctx
            .execution_unit_resolve_records()
            .iter()
            .filter(|record| {
                record.origin_kind == ExecutionUnitOriginKind::NestedPayload
                    && record.root_command_index == nested.root_command_index
                    && record.depth == nested.depth
                    && record.parsed_scope.raw_command == parsed.raw_command
            })
            .collect::<Vec<_>>();
        if records.is_empty() {
            continue;
        }
        records.sort_by(record_execution_order);

        next = compute_record_sequence_exit_state(&records, next, home, function_records_by_parent);
        saw_sourced_payload = true;
    }

    saw_sourced_payload.then_some(next)
}

fn base_cwd_for_record(
    ctx: &RunnerContext,
    record: &ExecutionUnitResolveRecord,
    initial_cwd: &str,
    records_by_node: &BTreeMap<NodeId, &ExecutionUnitResolveRecord>,
    effective_cwds: &BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &BTreeMap<NodeId, EffectiveCwd>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdState {
    // Assignment substitutions execute at their source position, not at the
    // entry cwd of a containing shell invocation. This is a source-scope
    // query over existing resolved records; it never parses or probes again.
    if let ExecutionUnitOriginLocator::CommandSubstitutionAssignmentValue {
        source_cwd_anchor, ..
    }
    | ExecutionUnitOriginLocator::ShellEvaluation {
        source_cwd_anchor, ..
    } = &record.origin_locator
        && !matches!(source_cwd_anchor, ShellSourceCwdAnchor::InvocationEntry)
    {
        let (scope_record_node_id, source_start_byte) = match source_cwd_anchor {
            ShellSourceCwdAnchor::RequestPosition { start_byte } => (None, *start_byte),
            ShellSourceCwdAnchor::RecordScopePosition {
                source_node_id,
                start_byte,
            } => (Some(source_node_id), *start_byte),
            ShellSourceCwdAnchor::InvocationEntry => unreachable!(),
        };
        return assignment_source_cwd(
            ctx,
            record,
            scope_record_node_id,
            source_start_byte,
            initial_cwd,
            records_by_node,
            effective_cwds,
            execution_cwd_overrides,
            function_records_by_parent,
        );
    }
    let parent_override = if matches!(
        record.origin_kind,
        ExecutionUnitOriginKind::Dispatch
            | ExecutionUnitOriginKind::NestedPayload
            | ExecutionUnitOriginKind::ShellCommandStringPayload
            | ExecutionUnitOriginKind::RecursivePayload
    ) && let Some(parent_execution_cwd) =
        execution_cwd_overrides.get(&record.parent_execution_node_id)
    {
        Some(CwdState::from(parent_execution_cwd))
    } else {
        None
    };
    let has_parent_override = parent_override.is_some();
    let parent_state = parent_override
        .or_else(|| parent_cwd_for_record(ctx, record, effective_cwds, execution_cwd_overrides))
        .unwrap_or_else(|| CwdState::known(initial_cwd));

    if record.origin_kind != ExecutionUnitOriginKind::Dispatch {
        return parent_state;
    }

    let parent_state = records_by_node
        .get(&record.parent_execution_node_id)
        .filter(|_| !has_parent_override)
        .and_then(|parent| {
            cwd_anchor_override(parent, &parent_state, ctx.request().home.as_deref())
        })
        .unwrap_or(parent_state);
    dispatch_entry_cwd(
        record.inherited_scope.dispatch_working_directory.as_ref(),
        parent_state,
    )
}

pub(crate) fn source_dispatch_entry_cwd(
    directory: Option<&DispatchWorkingDirectory>,
    base: &EffectiveCwd,
    bound: Option<&BoundInvocation>,
    home: Option<&str>,
) -> EffectiveCwd {
    let state = CwdState::from(base);
    let state = bound
        .filter(|bound| {
            !bound
                .effects
                .iter()
                .any(|e| e.kind == EffectKind::SetExecutionWorkingDirectory)
        })
        .and_then(|bound| bound_cwd_anchor_override(bound, &state, home))
        .unwrap_or(state);
    dispatch_entry_cwd(directory, state).to_effective()
}

fn dispatch_entry_cwd(
    directory: Option<&DispatchWorkingDirectory>,
    parent_state: CwdState,
) -> CwdState {
    match directory {
        None | Some(DispatchWorkingDirectory::Inherit) => parent_state,
        Some(DispatchWorkingDirectory::Unknown) => {
            if parent_state.is_empty() {
                parent_state
            } else {
                CwdState::unknown()
            }
        }
        Some(DispatchWorkingDirectory::ContainingDirectories {
            roots,
            start_points_excluded,
            may_escape,
        }) => {
            if parent_state.is_empty() {
                return parent_state;
            }
            let mut result = CwdState::empty();
            result.unknown = *may_escape || roots.is_empty();
            for root in roots {
                let subtree = resolve_cwd_operand(root, true, "raw_string", &parent_state, None);
                result.roots.extend(subtree.known);
                result.roots.extend(subtree.roots);
                result.unknown |= subtree.unknown;
                if !start_points_excluded {
                    // dirname must use argv spelling: '.' and '/dir/.' are
                    // not interchangeable with the normalized path '/dir'.
                    let root = root.trim_end_matches('/');
                    let parent = if root.is_empty() {
                        "/"
                    } else {
                        match root.rsplit_once('/') {
                            Some(("", _)) => "/",
                            Some((parent, _)) => parent,
                            None => ".",
                        }
                    };
                    result.merge(&resolve_cwd_operand(
                        parent,
                        true,
                        "raw_string",
                        &parent_state,
                        None,
                    ));
                }
            }
            result
        }
    }
}

/// Cwd-only shell events. State statements are not executable Graph records:
/// they preserve source order/status boundaries between real invocations.
fn cwd_source_events(
    parsed: &ParsedCommandArtifact,
) -> Vec<(Option<usize>, std::borrow::Cow<'_, CommandFact>)> {
    let mut events = parsed
        .commands
        .iter()
        .enumerate()
        .map(|(index, command)| (Some(index), std::borrow::Cow::Borrowed(command)))
        .collect::<Vec<_>>();
    let mut position = |span: &SourceSpan, top: &SourceSpan, scope: &Option<SourceSpan>| {
        events.push((
            None,
            std::borrow::Cow::Owned(CommandFact {
                command_name: None,
                command_name_runtime_data: false,
                text: String::new(),
                prefix_assignments: Vec::new(),
                tokens: Vec::new(),
                in_pipeline: false,
                foreground_pipeline: false,
                pipeline_position: None,
                pipeline_span: None,
                terminator: None,
                guarded: false,
                conditional_execution: false,
                shell_scope_span: scope.clone(),
                subshell_span: parsed.commands.iter().find_map(|command| {
                    command
                        .subshell_span
                        .as_ref()
                        .filter(|s| scope.as_ref() == Some(*s))
                        .cloned()
                }),
                outer_loop_end: None,
                control_flow_span: parsed.commands.iter().find_map(|command| {
                    command
                        .control_flow_span
                        .as_ref()
                        .filter(|s| scope.as_ref() == Some(*s))
                        .cloned()
                }),
                top_level_span: top.clone(),
                span: span.clone(),
            }),
        ));
    };
    for event in &parsed.assignment_commands {
        position(&event.span, &event.top_level_span, &event.shell_scope_span);
    }
    for event in &parsed.declaration_commands {
        position(&event.span, &event.top_level_span, &event.shell_scope_span);
    }
    for event in &parsed.unset_commands {
        position(&event.span, &event.top_level_span, &event.shell_scope_span);
    }
    for event in &parsed.function_definitions {
        position(&event.span, &event.top_level_span, &event.shell_scope_span);
    }
    let mut opening_spans = BTreeSet::new();
    for redirect in &parsed.redirections {
        if let Some(statement) = &redirect.opening_statement
            && opening_spans.insert((statement.span.start_byte, statement.span.end_byte))
        {
            events.push((None, std::borrow::Cow::Borrowed(statement)));
        }
    }
    events.sort_by_key(|(_, command)| (command.span.start_byte, command.span.end_byte));
    events
}

fn assignment_source_cwd(
    ctx: &RunnerContext,
    record: &ExecutionUnitResolveRecord,
    scope_record_node_id: Option<&NodeId>,
    source_start_byte: usize,
    initial_cwd: &str,
    records_by_node: &BTreeMap<NodeId, &ExecutionUnitResolveRecord>,
    effective_cwds: &BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &BTreeMap<NodeId, EffectiveCwd>,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdState {
    let (parsed, initial, scoped_records) = if let Some(scope_id) = scope_record_node_id {
        let Some(scope) = records_by_node
            .get(scope_id)
            .copied()
            .filter(|scope| scope.depth < record.depth)
        else {
            return CwdState::unknown();
        };
        let records = ctx
            .execution_unit_resolve_records()
            .iter()
            .filter(|r| {
                r.parent_execution_node_id == scope.parent_execution_node_id
                    && r.origin_kind == scope.origin_kind
                    && r.origin_locator == scope.origin_locator
                    && r.root_command_index == scope.root_command_index
                    && r.parsed_scope.raw_command == scope.parsed_scope.raw_command
            })
            .map(|r| (r.command_ref.command_index, r))
            .collect::<BTreeMap<_, _>>();
        (
            scope.parsed_scope.as_ref(),
            base_cwd_for_record(
                ctx,
                scope,
                initial_cwd,
                records_by_node,
                effective_cwds,
                execution_cwd_overrides,
                function_records_by_parent,
            ),
            records,
        )
    } else {
        let Some(parsed) = ctx.parsed_command() else {
            return CwdState::unknown();
        };
        let records = ctx
            .execution_unit_resolve_records()
            .iter()
            .filter(|r| r.origin_kind == ExecutionUnitOriginKind::TopLevel)
            .map(|r| (r.command_ref.command_index, r))
            .collect::<BTreeMap<_, _>>();
        (parsed, CwdState::known(initial_cwd), records)
    };
    cwd_at_scope_position(
        ctx,
        parsed,
        initial,
        &scoped_records,
        source_start_byte,
        scope_record_node_id.is_none(),
        function_records_by_parent,
    )
}

fn cwd_at_scope_position(
    ctx: &RunnerContext,
    parsed: &ParsedCommandArtifact,
    initial: CwdState,
    scoped_records: &BTreeMap<usize, &ExecutionUnitResolveRecord>,
    source_start_byte: usize,
    is_request_scope: bool,
    function_records_by_parent: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
) -> CwdState {
    if source_start_byte == 0 {
        return initial;
    }
    let events = cwd_source_events(parsed);
    let target_scope = events
        .iter()
        .find(|(_, command)| command.span.start_byte == source_start_byte)
        .map(|(_, command)| &command.shell_scope_span);
    let mut required_statuses = BTreeMap::<(usize, usize), u8>::new();
    for condition in parsed.status_conditions.iter().filter(|condition| {
        span_contains_byte(&condition.guarded_region, source_start_byte)
            && target_scope == Some(&condition.shell_scope_span)
    }) {
        *required_statuses
            .entry((
                condition.command_span.start_byte,
                condition.command_span.end_byte,
            ))
            .or_default() |= if condition.success { 1 } else { 2 };
    }
    let mut flow = CwdFlow::new(initial);
    let mut returned = CwdState::empty();
    let home = ctx.request().home.as_deref();
    for (event_index, (command_index, command)) in events.iter().enumerate() {
        if command.span.start_byte > source_start_byte {
            return CwdState::unknown();
        }
        let states = flow.prepare_command(command);
        if command.span.start_byte == source_start_byte {
            return returned.merged(&cwd_state_for_scoped_states(&states));
        }
        let resolved = command_index.and_then(|index| scoped_records.get(&index).copied());
        if resolved.is_some_and(has_scope_return) {
            returned.merge(&returned_cwd(&states));
        }
        // An unconditional declared termination stops later source positions
        // only in its own shell frame, not in a containing shell/job.
        if let Some(record) = resolved
            && !command.guarded
            && !command.conditional_execution
            && command.terminator != Some(StatementTerminator::Background)
            && events
                .iter()
                .find(|(_, target)| target.span.start_byte == source_start_byte)
                .is_some_and(|(_, target)| target.shell_scope_span == command.shell_scope_span)
            && matches!(&record.result, ResolveInvocationArtifactResult::Resolved(r)
                if r.bound.definitely_terminates_current_shell())
        {
            return returned;
        }
        let mut outcome = if let Some(resolved) = resolved {
            if is_request_scope {
                request_command_outcome_for_scoped_states(
                    ctx,
                    command_index.unwrap(),
                    command,
                    Some(resolved),
                    function_records_by_parent
                        .get(&resolved.source_node_id)
                        .map(Vec::as_slice),
                    function_records_by_parent,
                    states,
                    home,
                )
            } else {
                record_command_outcome_for_scoped_states(
                    resolved,
                    command,
                    states,
                    home,
                    function_records_by_parent,
                )
            }
        } else {
            let mut outcome = ScopedCwdOutcome::default();
            for state in states {
                merge_scoped_outcome_into(
                    &mut outcome,
                    scoped_outcome_from_cwd(&state, unchanged_command_outcome(&state.cwd)),
                );
            }
            outcome
        };
        // Condition this replay on actually reaching the requested source
        // position. An enclosing `&& compound` still guards every statement
        // inside that compound, even after an internal semicolon. Keep exit
        // and unrelated source-position queries unconditioned.
        if let Some(status) =
            required_statuses.get(&(command.span.start_byte, command.span.end_byte))
        {
            if status & 1 != 0 {
                outcome.failure.clear();
            }
            if status & 2 != 0 {
                outcome.success.clear();
            }
        }
        // Only the immediately following separator belongs to this event.
        // Operators inside later assignments/substitutions are not connectors.
        let gap = events
            .get(event_index + 1)
            .and_then(|(_, next)| {
                parsed
                    .raw_command
                    .get(command.span.end_byte..next.span.start_byte)
            })
            .unwrap_or("")
            .trim_start_matches([' ', '\t']);
        let connector = if command.terminator == Some(StatementTerminator::Background) {
            CommandConnector::Background
        } else if gap.starts_with("&&") {
            CommandConnector::And
        } else if gap.starts_with("||") {
            CommandConnector::Or
        } else if gap.starts_with('&') {
            CommandConnector::Background
        } else {
            CommandConnector::Sequence
        };
        flow.record_outcome(outcome, connector);
    }
    CwdState::unknown()
}

fn compute_shell_redirection_cwds(
    ctx: &RunnerContext,
    initial_cwd: &str,
    records_by_node: &BTreeMap<NodeId, &ExecutionUnitResolveRecord>,
    functions: &BTreeMap<NodeId, Vec<&ExecutionUnitResolveRecord>>,
    cwds: &mut BTreeMap<NodeId, EffectiveCwd>,
    overrides: &BTreeMap<NodeId, EffectiveCwd>,
) {
    for scope in ctx.shell_redirection_scopes() {
        let representative = scope
            .representative_record_node_id
            .as_ref()
            .and_then(|id| records_by_node.get(id).copied());
        let initial = if scope.is_request_scope {
            CwdState::known(initial_cwd)
        } else if let Some(record) = representative {
            base_cwd_for_record(
                ctx,
                record,
                initial_cwd,
                records_by_node,
                cwds,
                overrides,
                functions,
            )
        } else if let ExecutionUnitOriginLocator::CommandSubstitutionAssignmentValue {
            source_cwd_anchor,
            ..
        }
        | ExecutionUnitOriginLocator::ShellEvaluation {
            source_cwd_anchor, ..
        } = &scope.origin_locator
        {
            match source_cwd_anchor {
                ShellSourceCwdAnchor::RequestPosition { start_byte } => {
                    let records = ctx
                        .execution_unit_resolve_records()
                        .iter()
                        .filter(|r| r.origin_kind == ExecutionUnitOriginKind::TopLevel)
                        .map(|r| (r.command_ref.command_index, r))
                        .collect();
                    ctx.parsed_command()
                        .map(|parsed| {
                            cwd_at_scope_position(
                                ctx,
                                parsed,
                                CwdState::known(initial_cwd),
                                &records,
                                *start_byte,
                                true,
                                functions,
                            )
                        })
                        .unwrap_or_else(CwdState::unknown)
                }
                ShellSourceCwdAnchor::RecordScopePosition {
                    source_node_id,
                    start_byte,
                } => {
                    if let Some(record) = records_by_node.get(source_node_id).copied() {
                        let initial = base_cwd_for_record(
                            ctx,
                            record,
                            initial_cwd,
                            records_by_node,
                            cwds,
                            overrides,
                            functions,
                        );
                        let records = ctx
                            .execution_unit_resolve_records()
                            .iter()
                            .filter(|r| scope_key_for_record(r) == scope_key_for_record(record))
                            .map(|r| (r.command_ref.command_index, r))
                            .collect();
                        cwd_at_scope_position(
                            ctx,
                            &record.parsed_scope,
                            initial,
                            &records,
                            *start_byte,
                            false,
                            functions,
                        )
                    } else {
                        CwdState::unknown()
                    }
                }
                ShellSourceCwdAnchor::InvocationEntry => overrides
                    .get(&scope.parent_execution_node_id)
                    .or_else(|| cwds.get(&scope.parent_execution_node_id))
                    .map(CwdState::from)
                    .unwrap_or_else(CwdState::unknown),
            }
        } else {
            overrides
                .get(&scope.parent_execution_node_id)
                .or_else(|| cwds.get(&scope.parent_execution_node_id))
                .map(CwdState::from)
                .unwrap_or_else(CwdState::unknown)
        };
        let records = ctx
            .execution_unit_resolve_records()
            .iter()
            .filter(|r| {
                if scope.is_request_scope {
                    r.origin_kind == ExecutionUnitOriginKind::TopLevel
                } else {
                    r.parent_execution_node_id == scope.parent_execution_node_id
                        && r.origin_kind == scope.origin_kind
                        && r.origin_locator == scope.origin_locator
                        && r.parsed_scope.raw_command == scope.parsed.raw_command
                        && r.root_command_index == scope.root_command_index
                }
            })
            .map(|r| (r.command_ref.command_index, r))
            .collect();
        for unit in &scope.units {
            let state = cwd_at_scope_position(
                ctx,
                &scope.parsed,
                initial.clone(),
                &records,
                unit.opening_statement.span.start_byte,
                scope.is_request_scope,
                functions,
            );
            cwds.insert(unit.source_node_id.clone(), state.to_effective());
        }
    }
}

/// Process-local chdir affects tool operands and descendants, while the caller
/// shell and its redirections retain the entry cwd.
fn execution_cwd_override_for_record(
    ctx: &RunnerContext,
    record: &ExecutionUnitResolveRecord,
    base: &CwdState,
    home: Option<&str>,
) -> Option<CwdState> {
    let home = record.bindings.tilde_home_with_default(home);
    let bound = match &record.result {
        ResolveInvocationArtifactResult::Resolved(resolved) => &resolved.bound,
        ResolveInvocationArtifactResult::SelectionError {
            partial_bound: Some(bound),
            ..
        } => bound,
        _ => return None,
    };
    execution_cwd_override(
        bound,
        base,
        home,
        Some(crate::support::ExecutionResolveRecordRef::relative_to_supplied_base(record)),
        Some(ctx),
    )
}

fn execution_cwd_override(
    bound: &BoundInvocation,
    base: &CwdState,
    home: Option<&str>,
    record: Option<crate::support::ExecutionResolveRecordRef<'_>>,
    ctx: Option<&RunnerContext>,
) -> Option<CwdState> {
    let effect = bound
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::SetExecutionWorkingDirectory)?;
    let target = match &effect.target {
        EffectTarget::ConfiguredPath(target) => target,
        EffectTarget::Slot(slot) => {
            return Some(ordered_execution_cwd(bound, slot.as_str(), base, ctx));
        }
        _ => return Some(CwdState::unknown()),
    };
    if base.is_empty() {
        return Some(CwdState::empty());
    }
    let mut result = CwdState::empty();
    let mut applicable = false;
    let domain = base.to_effective();
    for case in domain.cases() {
        let Some(path) = crate::path::resolve_configured_path(
            bound,
            target,
            case.resolution_base("/"),
            home,
            record,
        ) else {
            continue;
        };
        applicable = true;
        result.add_resolution(project_path_at_cwd(
            path.resolution,
            path.cwd_dependent,
            case,
        ));
    }
    applicable.then_some(result)
}

fn ordered_execution_cwd(
    bound: &BoundInvocation,
    slot: &str,
    base: &CwdState,
    ctx: Option<&RunnerContext>,
) -> CwdState {
    let mut cwd = base.clone();
    let mut resolver = ctx.map(|ctx| crate::path::namespace::NamespaceResolver::new(ctx.filesystem_view()));
    let values = bound.bound_parameters.iter()
        .filter(|parameter| parameter.name.as_str() == slot)
        .flat_map(|parameter| parameter.semantic_values());
    for value in values {
        use caushell_profile::{SemanticValueResolution, ValueProjection, project_semantic_value};
        let Some(SemanticValueResolution::Known(directory)) =
            project_semantic_value(&ValueProjection::Identity, value)
        else {
            cwd = CwdState::unknown();
            continue;
        };
        if directory.is_empty() {
            cwd = CwdState::unknown();
            continue;
        }
        let relative = !directory.starts_with('/');
        let mut next = CwdState::empty();
        for case in cwd.to_effective().cases() {
            let spelling = if relative {
                format!("{}/{}", case.resolution_base("/").trim_end_matches('/'), directory)
            } else {
                directory.clone()
            };
            // A physical chdir interprets parent components after symlinks.
            let resolution = if spelling.split('/').any(|part| part == "..") {
                resolver.as_mut().and_then(|resolver| {
                    let (result, _) = resolver.resolve(&spelling, caushell_types::PathTargetAccess::Follow);
                    match result {
                        caushell_types::SemanticResolution::Resolved { value } => Some(value),
                        _ => None,
                    }
                })
            } else {
                Some(PathResolution::Concrete { path: normalize_shell_path(&spelling) })
            };
            if let Some(resolution) = resolution {
                next.add_resolution(project_path_at_cwd(resolution, relative, case));
            } else {
                next.add_unknown();
            }
        }
        cwd = next;
    }
    cwd
}

/// Source-time directory projection for consumers that run before Graph cwd annotation.
pub(crate) fn source_scope_execution_cwds(
    parsed: &ParsedCommandArtifact,
    request: &caushell_types::CheckRequest,
    initial: &EffectiveCwd,
    observations: &[(
        ResolveInvocationArtifactResult,
        caushell_profile::SessionBindings,
    )],
) -> (Vec<EffectiveCwd>, Vec<EffectiveCwd>) {
    let mut flow = CwdFlow::new(CwdState::from(initial));
    let mut cwds = Vec::new();
    let mut shell_cwds = Vec::new();
    for (index, (command, (result, bindings))) in
        parsed.commands.iter().zip(observations).enumerate()
    {
        let connector = connector_after_command(parsed, index, command);
        let (shell, execution) = flow.source_command(command, result, bindings, request, connector);
        shell_cwds.push(shell);
        cwds.push(execution);
    }
    (shell_cwds, cwds)
}

pub(crate) fn assignment_input_cwds(
    parsed: &ParsedCommandArtifact,
    request: &caushell_types::CheckRequest,
    initial: &EffectiveCwd,
    observations: &[(ResolveInvocationArtifactResult, caushell_profile::SessionBindings)],
    start: usize,
) -> Option<(EffectiveCwd, Vec<EffectiveCwd>)> {
    let mut flow = CwdFlow::new(CwdState::from(initial));
    let mut cwds = Vec::new();
    let events = cwd_source_events(parsed);
    for (pos, (index, command)) in events.iter().enumerate() {
        if command.span.start_byte == start {
            let states = flow.prepare_command(command);
            return Some((cwd_state_for_scoped_states(&states).to_effective(), cwds));
        }
        let next = events.get(pos + 1)?.1.span.start_byte;
        let connector = connector_before(parsed, command, next);
        if let Some(index) = index {
            let (result, bindings) = observations.get(*index)?;
            cwds.push(flow.source_command(command, result, bindings, request, connector).1);
        } else {
            let mut outcome = ScopedCwdOutcome::default();
            for state in flow.prepare_command(command) {
                let unchanged = unchanged_command_outcome(&state.cwd);
                merge_scoped_outcome_into(&mut outcome, scoped_outcome_from_cwd(&state, unchanged));
            }
            flow.record_outcome(outcome, connector);
        }
    }
    None
}

impl CwdFlow {
    fn source_command(
        &mut self,
        command: &CommandFact,
        result: &ResolveInvocationArtifactResult,
        bindings: &caushell_profile::SessionBindings,
        request: &caushell_types::CheckRequest,
        connector: CommandConnector,
    ) -> (EffectiveCwd, EffectiveCwd) {
        let states = self.prepare_command(command);
        let base = cwd_state_for_scoped_states(&states);
        let shell = base.to_effective();
        let home = bindings.tilde_home_with_default(request.home.as_deref());
        let bound = match result {
            ResolveInvocationArtifactResult::Resolved(r) => Some(&r.bound),
            ResolveInvocationArtifactResult::SelectionError { partial_bound, .. } => {
                partial_bound.as_ref()
            }
            _ => None,
        };
        let execution = bound
            .and_then(|b| execution_cwd_override(b, &base, home, None, None))
            .unwrap_or(base)
            .to_effective();
        let mut outcome = ScopedCwdOutcome::default();
        for state in states {
            let changes_through_body = command_can_update_current_shell(command)
                && (command
                    .command_name
                    .as_deref()
                    .is_some_and(|name| bindings.function_binding(name).is_some())
                    || bound.is_some_and(|b| {
                        b.effects
                            .iter()
                            .any(|e| e.kind == EffectKind::SourceScriptIntoCurrentShell)
                    }));
            let cwd_outcome = if changes_through_body {
                CwdOutcome {
                    success: CwdState::unknown(),
                    failure: state.cwd.clone(),
                }
            } else if let Some(update) =
                current_shell_cwd_update_for_result(result, command, &state.cwd, home)
            {
                CwdOutcome {
                    success: update.success,
                    failure: state.cwd.clone(),
                }
            } else {
                unchanged_command_outcome(&state.cwd)
            };
            merge_scoped_outcome_into(&mut outcome, scoped_outcome_from_cwd(&state, cwd_outcome));
        }
        self.record_outcome(outcome, connector);
        (shell, execution)
    }
}

pub(crate) fn source_invocation_execution_cwd(
    bound: &BoundInvocation,
    base: &EffectiveCwd,
    bindings: &caushell_profile::SessionBindings,
    home: Option<&str>,
) -> EffectiveCwd {
    execution_cwd_override(
        bound,
        &CwdState::from(base),
        bindings.tilde_home_with_default(home),
        None,
        None,
    )
    .map(|s| s.to_effective())
    .unwrap_or_else(|| base.clone())
}

fn parent_cwd_for_record(
    ctx: &RunnerContext,
    record: &ExecutionUnitResolveRecord,
    effective_cwds: &BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &BTreeMap<NodeId, EffectiveCwd>,
) -> Option<CwdState> {
    if record.origin_kind == ExecutionUnitOriginKind::NestedPayload {
        if let Some(cwd) = ctx
            .nested_payload_records()
            .iter()
            .find(|nested| {
                crate::support::nested_payload_node_id(
                    &ctx.request().session_id,
                    ctx.request().sequence_no,
                    nested.record_id.0,
                ) == record.parent_execution_node_id
            })
            .and_then(|nested| nested.execution_cwd.as_ref())
        {
            return Some(CwdState::from(cwd));
        }
    }
    if let Some(cwd) = effective_cwds.get(&record.parent_execution_node_id) {
        return Some(CwdState::from(cwd));
    }

    if record.origin_kind != ExecutionUnitOriginKind::NestedPayload {
        return None;
    }

    nested_payload_parent_cwd(ctx, record, effective_cwds, execution_cwd_overrides)
}

fn nested_payload_parent_cwd(
    ctx: &RunnerContext,
    record: &ExecutionUnitResolveRecord,
    effective_cwds: &BTreeMap<NodeId, EffectiveCwd>,
    execution_cwd_overrides: &BTreeMap<NodeId, EffectiveCwd>,
) -> Option<CwdState> {
    let parsed_request = ctx.parsed_command()?;

    for nested in ctx.nested_payload_records() {
        if nested.root_command_index != record.root_command_index || nested.depth != record.depth {
            continue;
        }

        let NestedPayloadResolution::Parsed { parsed, .. } = &nested.resolution else {
            continue;
        };
        if parsed.raw_command != record.parsed_scope.raw_command {
            continue;
        }

        let parent_node_id = match &nested.parent_ref {
            NestedPayloadParentRef::RootCommand { command_index } => {
                let command = parsed_request.commands.get(*command_index)?;
                source_node_id_for_command(ctx.request(), parsed_request, *command_index, command)
            }
            NestedPayloadParentRef::DerivedInvocation { node_id } => node_id.clone(),
        };

        // The payload's synthetic parent is not the native invocation node.
        // Preserve that invocation's execution-only cwd at this boundary.
        return execution_cwd_overrides
            .get(&parent_node_id)
            .or_else(|| effective_cwds.get(&parent_node_id))
            .map(CwdState::from);
    }

    None
}

fn close_completed_scopes(
    current: &mut CwdState,
    active_scopes: &mut Vec<ActiveCwdScope>,
    command_start: usize,
) {
    while active_scopes
        .last()
        .is_some_and(|scope| !span_contains_byte(&scope.id.span, command_start))
    {
        let Some(scope) = active_scopes.pop() else {
            break;
        };
        match scope.id.kind {
            CwdScopeKind::Subshell => {
                *current = scope.outer_state;
            }
            CwdScopeKind::ControlFlow => {
                *current = scope.outer_state.merged(current);
            }
        }
    }
}

fn close_all_scopes(current: &mut CwdState, active_scopes: &mut Vec<ActiveCwdScope>) {
    while let Some(scope) = active_scopes.pop() {
        match scope.id.kind {
            CwdScopeKind::Subshell => {
                *current = scope.outer_state;
            }
            CwdScopeKind::ControlFlow => {
                *current = scope.outer_state.merged(current);
            }
        }
    }
}

fn open_command_scopes(
    command: &CommandFact,
    current: &mut CwdState,
    active_scopes: &mut Vec<ActiveCwdScope>,
) {
    let mut desired = command_cwd_scopes(command);
    desired.sort_by(|left, right| {
        left.span
            .start_byte
            .cmp(&right.span.start_byte)
            .then_with(|| right.span.end_byte.cmp(&left.span.end_byte))
            .then_with(|| left.kind.cmp(&right.kind))
    });

    for id in desired {
        if active_scopes.iter().any(|scope| scope.id == id) {
            continue;
        }
        active_scopes.push(ActiveCwdScope {
            id,
            outer_state: current.clone(),
        });
    }
}

fn command_cwd_scopes(command: &CommandFact) -> Vec<CwdScopeId> {
    let mut scopes = Vec::new();
    if let Some(span) = &command.control_flow_span {
        scopes.push(CwdScopeId {
            kind: CwdScopeKind::ControlFlow,
            span: span.clone(),
        });
    }
    if let Some(span) = &command.subshell_span {
        scopes.push(CwdScopeId {
            kind: CwdScopeKind::Subshell,
            span: span.clone(),
        });
    }
    // A compound pipeline element can contain several commands. cd affects
    // siblings in that frame; explicit subshells remain isolated.
    if let Some(span) = &command.shell_scope_span
        && command.subshell_span.as_ref() != Some(span)
    {
        scopes.push(CwdScopeId {
            // The final element can run in the caller (e.g. Bash lastpipe).
            // Without an execution-mode proof retain both exit directories.
            kind: if command.in_pipeline
                && matches!(
                    command.pipeline_position,
                    Some(
                        caushell_parse::PipelinePosition::Last
                            | caushell_parse::PipelinePosition::Only
                    )
                ) {
                CwdScopeKind::ControlFlow
            } else {
                CwdScopeKind::Subshell
            },
            span: span.clone(),
        });
    }
    scopes
}

fn span_contains_byte(span: &SourceSpan, byte: usize) -> bool {
    span.start_byte <= byte && byte < span.end_byte
}

fn connector_after_command(
    parsed: &ParsedCommandArtifact,
    command_index: usize,
    command: &CommandFact,
) -> CommandConnector {
    let next = parsed.commands.get(command_index.saturating_add(1));
    connector_before(parsed, command, next.map_or(command.span.end_byte, |c| c.span.start_byte))
}

fn connector_before(
    parsed: &ParsedCommandArtifact,
    command: &CommandFact,
    next_start: usize,
) -> CommandConnector {
    if command.terminator == Some(StatementTerminator::Background) {
        return CommandConnector::Background;
    }
    let start = command.span.end_byte.min(parsed.raw_command.len());
    let end = next_start.min(parsed.raw_command.len());
    let gap = if start <= end {
        parsed.raw_command.get(start..end).unwrap_or("")
    } else {
        ""
    };

    // Redirect destinations are data, even when they contain && or ||. Mask
    // only their parsed source extents before inspecting the next connector;
    // comments, compound closers and unknown syntax retain sequence merging.
    let mut gap = gap.as_bytes().to_vec();
    for redirect in &parsed.redirections {
        let from = redirect.span.start_byte.max(start);
        let to = redirect.span.end_byte.min(end);
        if from < to {
            for byte in &mut gap[from - start..to - start] {
                if !matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
        }
    }
    let gap = String::from_utf8_lossy(&gap);
    let gap = gap.trim_start_matches([' ', '\t']);
    if gap.starts_with("&&") {
        CommandConnector::And
    } else if gap.starts_with("||") {
        CommandConnector::Or
    } else {
        CommandConnector::Sequence
    }
}

pub(super) fn pwd_on_success(ctx: &RunnerContext) -> Option<Box<str>> {
    let parsed = ctx.parsed_command()?;
    let ([command], [record]) = (
        parsed.commands.as_slice(),
        ctx.execution_unit_resolve_records(),
    ) else {
        return None;
    };
    if parsed.shell_kind != caushell_types::ShellKind::Bash
        || crate::support::collect_top_level_units(parsed).len() != 1
    {
        return None;
    }
    // A relative cd starts from Bash's logical PWD, which can differ from cwd.
    let base = match record.bindings.get("PWD")?.value {
        caushell_types::SessionVariableValue::ExactScalar(path) => CwdState::known(path.clone()),
        _ => CwdState::unknown(),
    };
    let update = current_shell_cwd_update(record, command, &base, ctx.request().home.as_deref())?;
    match update.success.to_effective() {
        EffectiveCwd::Known(path) => Some(path.into_boxed_str()),
        _ => None,
    }
}

fn current_shell_cwd_update(
    record: &ExecutionUnitResolveRecord,
    command: &CommandFact,
    current: &CwdState,
    home: Option<&str>,
) -> Option<CwdUpdate> {
    let home = record.bindings.tilde_home_with_default(home);
    current_shell_cwd_update_for_result(&record.result, command, current, home)
}

fn current_shell_cwd_update_for_result(
    result: &ResolveInvocationArtifactResult,
    command: &CommandFact,
    current: &CwdState,
    home: Option<&str>,
) -> Option<CwdUpdate> {
    if !command_may_change_current_shell_cwd(result, command) {
        return None;
    }

    let ResolveInvocationArtifactResult::Resolved(resolved) = result else {
        return unresolved_cwd_command_updates_unknown(result, command)
            .map(|success| CwdUpdate { success });
    };

    let mut update = None;
    for effect in &resolved.bound.effects {
        if effect.kind != EffectKind::SetCurrentWorkingDirectory {
            continue;
        }
        let success = cwd_update_for_effect(
            &resolved.normalized_command_name,
            &resolved.bound,
            &effect.target,
            current,
            home,
        );
        update = Some(CwdUpdate { success });
    }

    update
}

/// A shell-visible cwd effect can also update shell variables, even when its
/// destination or success cannot be resolved.
pub(crate) fn command_may_change_current_shell_cwd(
    result: &ResolveInvocationArtifactResult,
    command: &CommandFact,
) -> bool {
    command_can_update_current_shell(command)
        && match result {
            ResolveInvocationArtifactResult::Resolved(r) => {
                !has_applied_modifier(&r.bound, "no_cd")
                    && r.bound.effects.iter().any(|e| e.kind == EffectKind::SetCurrentWorkingDirectory)
            }
            _ => unresolved_cwd_command_updates_unknown(result, command).is_some(),
        }
}

fn command_can_update_current_shell(command: &CommandFact) -> bool {
    command.terminator != Some(StatementTerminator::Background)
}

fn unresolved_cwd_command_updates_unknown(
    result: &ResolveInvocationArtifactResult,
    command: &CommandFact,
) -> Option<CwdState> {
    let command_name = match result {
        ResolveInvocationArtifactResult::MissingCommandName { .. } => {
            command.command_name.as_deref()
        }
        ResolveInvocationArtifactResult::NoProfile {
            normalized_command_name,
            ..
        }
        | ResolveInvocationArtifactResult::SelectionError {
            normalized_command_name,
            ..
        } => Some(normalized_command_name.as_str()),
        ResolveInvocationArtifactResult::Resolved(_) => None,
    };

    matches!(command_name, Some("cd" | "pushd" | "popd")).then_some(CwdState::unknown())
}

fn cwd_update_for_effect(
    normalized_command_name: &str,
    bound: &BoundInvocation,
    target: &EffectTarget,
    current: &CwdState,
    home: Option<&str>,
) -> CwdState {
    match target {
        EffectTarget::Slot(slot_name) => {
            cwd_state_from_slot(bound, slot_name.as_str(), current, home)
        }
        EffectTarget::None if normalized_command_name == "cd" => home
            .map(|home| CwdState::known(normalize_shell_path(home)))
            .unwrap_or_else(CwdState::unknown),
        EffectTarget::None => CwdState::unknown(),
        EffectTarget::ToolConventionPath(_)
        | EffectTarget::ConfiguredPath(_)
        | EffectTarget::DerivedPath(_)
        | EffectTarget::MutationScope(_)
        | EffectTarget::VariableName(_)
        | EffectTarget::ImplicitInput(_)
        | EffectTarget::Dispatch(_)
        | EffectTarget::NetworkListener(_) => CwdState::unknown(),
    }
}

fn cwd_state_from_slot(
    bound: &BoundInvocation,
    slot_name: &str,
    current: &CwdState,
    home: Option<&str>,
) -> CwdState {
    let Some(value) = bound_argument_values_for_slot(bound, slot_name)
        .last()
        .copied()
    else {
        return CwdState::unknown();
    };

    resolve_bound_path_value(value, current, home)
}

fn cwd_anchor_override(
    record: &ExecutionUnitResolveRecord,
    base: &CwdState,
    home: Option<&str>,
) -> Option<CwdState> {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &record.result else {
        return None;
    };

    bound_cwd_anchor_override(&resolved.bound, base, home)
}

fn bound_cwd_anchor_override(
    bound: &BoundInvocation,
    base: &CwdState,
    home: Option<&str>,
) -> Option<CwdState> {
    if bound.archive_extraction.is_some()
        && bound.effects.iter().any(|effect| {
            matches!(&effect.target, caushell_profile::EffectTarget::DerivedPath(target)
            if target.rule == caushell_types::DerivedPathRule::ArchiveMembers)
        })
    {
        return None;
    }
    let value = bound
        .bound_parameters
        .iter()
        .filter(|parameter| is_working_directory_cwd_anchor(parameter.semantic.clone()))
        .flat_map(|parameter| parameter.values.iter())
        .last()?;

    Some(resolve_bound_path_value(value, base, home))
}

fn is_working_directory_cwd_anchor(semantic: SemanticType) -> bool {
    matches!(
        semantic,
        SemanticType::Path(path)
            if path.role == PathRole::CwdAnchor
                && path.purpose == Some(PathPurpose::WorkingDirectory)
    )
}

fn bound_argument_values_for_slot<'a>(
    bound: &'a BoundInvocation,
    slot_name: &str,
) -> Vec<&'a BoundValue> {
    bound
        .bound_parameters
        .iter()
        .filter(|parameter| parameter.name.as_str() == slot_name)
        .flat_map(|parameter| parameter.values.iter())
        .collect()
}

fn resolve_bound_path_value(value: &BoundValue, cwd: &CwdState, home: Option<&str>) -> CwdState {
    let BoundValue::Argument {
        text,
        quoted,
        node_kind,
        materialization,
        ..
    } = value
    else {
        return CwdState::unknown();
    };

    let (effective_quoted, effective_node_kind) = match materialization {
        BoundArgumentMaterialization::Literal => (*quoted, node_kind.as_str()),
        BoundArgumentMaterialization::ResolvedExactScalar { .. }
        | BoundArgumentMaterialization::ResolvedRuntimeProduced { .. } => (true, "string"),
        BoundArgumentMaterialization::RuntimeData => (true, "raw_string"),
    };

    resolve_cwd_operand_with_tilde(
        text,
        effective_quoted,
        effective_node_kind,
        cwd,
        home,
        value.allows_shell_tilde_expansion(),
    )
}

fn resolve_cwd_operand(
    text: &str,
    quoted: bool,
    node_kind: &str,
    cwd: &CwdState,
    home: Option<&str>,
) -> CwdState {
    resolve_cwd_operand_with_tilde(text, quoted, node_kind, cwd, home, true)
}

fn resolve_cwd_operand_with_tilde(
    text: &str,
    quoted: bool,
    node_kind: &str,
    cwd: &CwdState,
    home: Option<&str>,
    allow_tilde_expansion: bool,
) -> CwdState {
    let trimmed = text.trim();

    if trimmed.starts_with('/')
        || (allow_tilde_expansion && cwd_independent_operand(trimmed, quoted))
    {
        return crate::path::resolve_path_operand_with_tilde(
            trimmed,
            quoted,
            node_kind,
            "/",
            home,
            allow_tilde_expansion,
        )
        .map(CwdState::known)
        .unwrap_or_else(CwdState::unknown);
    }

    let mut state = CwdState::empty();
    for base in &cwd.known {
        if let Some(resolved) = crate::path::resolve_path_operand_with_tilde(
            trimmed,
            quoted,
            node_kind,
            base,
            home,
            allow_tilde_expansion,
        ) {
            state.add_known(resolved);
        }
    }
    for root in &cwd.roots {
        if let Some(path) = crate::path::resolve_path_operand_with_tilde(
            trimmed,
            quoted,
            node_kind,
            root,
            home,
            allow_tilde_expansion,
        ) {
            state.add_resolution(project_path_at_cwd(
                PathResolution::Concrete { path },
                true,
                CwdPathContext::Subtree(root),
            ));
        } else {
            state.add_unknown();
        }
    }

    if cwd.unknown || state.is_empty() {
        state.add_unknown();
    }

    state
}

fn cwd_independent_operand(text: &str, quoted: bool) -> bool {
    text.starts_with('/') || (!quoted && (text == "~" || text.starts_with("~/")))
}

fn has_applied_modifier(bound: &BoundInvocation, modifier_id: &str) -> bool {
    bound
        .applied_modifiers
        .iter()
        .any(|modifier| modifier.as_str() == modifier_id)
}

#[cfg(test)]
mod tests {
    use super::ComputeEffectiveCwdPass;
    use crate::{ParseCommandPass, ProjectTopLevelCommandsPass, ResolveInvocationPass};
    use caushell_graph::{NodeId, SessionGraph};
    use caushell_profile::ProfileRegistry;
    use caushell_runner::{EffectiveCwd, PassRunner, RunnerContext, SessionView};
    use caushell_types::{
        CheckRequest, CommandSequenceNo, RuntimeMetadata, SessionId, SessionSummary, ShellKind,
    };

    fn sample_request(command: &str, cwd: &str) -> CheckRequest {
        CheckRequest {
            session_id: SessionId::new("sess-1"),
            sequence_no: CommandSequenceNo::new(1),
            command: command.to_string(),
            shell_state_before: caushell_types::ShellStateSnapshot::new(cwd.to_string()),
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

    fn run_pass(command: &str, cwd: &str) -> RunnerContext {
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(ResolveInvocationPass::new(
            ProfileRegistry::built_in().expect("expected built-in registry"),
        ));
        runner.register_session_transform_pass(ComputeEffectiveCwdPass);

        let graph = SessionGraph::new();
        let summary = SessionSummary::default();
        let mut ctx = RunnerContext::new(sample_request(command, cwd));

        runner.run(SessionView::new(&graph, &summary), &mut ctx);
        ctx
    }

    fn substitution_cwds(source: &str) -> std::collections::BTreeSet<String> {
        let ctx = run_pass(source, "/tmp/project");
        let record = ctx
            .execution_unit_resolve_records()
            .iter()
            .find(|r| r.rendered_command_text == "./program")
            .unwrap();
        let cwd = ctx.execution_cwd_for_node(&record.source_node_id).unwrap();
        assert!(!cwd.has_unknown(), "{source}: {cwd:?}");
        cwd.known_cwds().into_iter().map(str::to_owned).collect()
    }

    #[test]
    fn assignment_directory_follows_the_connecting_operator() {
        use caushell_profile::{
            InvocationRuntimeContext, SessionBindings, resolve_invocation_artifact_with_bindings,
        };

        let registry = ProfileRegistry::built_in().unwrap();
        for (connector, expected) in [("&&", "/tmp/project/build"), ("||", "/tmp/project")] {
            let source = format!("cd build {connector} rev=$(cat refs)");
            let request = sample_request(&source, "/tmp/project");
            let parsed = caushell_parse::parse_command(&source, ShellKind::Bash).unwrap();
            let bindings = SessionBindings::new();
            let result = resolve_invocation_artifact_with_bindings(
                &registry,
                &parsed.commands[0],
                InvocationRuntimeContext::default().with_shell_kind(ShellKind::Bash),
                &bindings,
            );
            let entry = EffectiveCwd::known("/tmp/project");
            let (cwd, previous) = super::assignment_input_cwds(
                &parsed,
                &request,
                &entry,
                &[(result, bindings)],
                parsed.assignment_commands[0].span.start_byte,
            )
            .unwrap();
            assert_eq!(cwd, EffectiveCwd::known(expected));
            assert_eq!(previous, [entry]);
        }
    }

    #[test]
    fn source_replay_keeps_compound_status_across_multiple_assignments() {
        for compound in [
            "for n in 1 2; do first=$(printf a); second=$(./program); done",
            "{ first=$(printf a); second=$(./program); }",
        ] {
            assert_eq!(
                substitution_cwds(&format!("cd build && printf x && {compound}")),
                std::collections::BTreeSet::from(["/tmp/project/build".into()])
            );
            assert_eq!(
                substitution_cwds(&format!("cd build || {compound}")),
                std::collections::BTreeSet::from(["/tmp/project".into()])
            );
            assert_eq!(
                substitution_cwds(&format!("cd build; {compound}")),
                std::collections::BTreeSet::from([
                    "/tmp/project".into(),
                    "/tmp/project/build".into()
                ])
            );
        }
    }

    #[test]
    fn source_replay_conditions_do_not_leak_after_compound_or_across_shell_frame() {
        let expected =
            std::collections::BTreeSet::from(["/tmp/project".into(), "/tmp/project/build".into()]);
        assert_eq!(
            substitution_cwds("cd build && { first=$(printf a); }; second=$(./program)"),
            expected
        );
        assert_eq!(
            substitution_cwds("(cd build && printf x); second=$(./program)"),
            std::collections::BTreeSet::from(["/tmp/project".into()])
        );
        assert_eq!(
            substitution_cwds("if cd build; then first=$(printf a); second=$(./program); fi"),
            std::collections::BTreeSet::from(["/tmp/project/build".into()])
        );
        assert_eq!(
            substitution_cwds(
                "if cd build; then printf a; else first=$(printf a); second=$(./program); fi"
            ),
            std::collections::BTreeSet::from(["/tmp/project".into()])
        );
    }

    #[test]
    fn compute_effective_cwd_tracks_static_cd_for_following_command() {
        let ctx = run_pass("cd / && rm -rf etc", "/tmp/project");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Known("/".into()))
        );
        assert_eq!(
            ctx.request_exit_cwd(),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".into(),
                "/tmp/project".into()
            ]))
        );
    }

    #[test]
    fn declarative_process_chdir_is_generic_and_does_not_change_caller_shell() {
        let profile = caushell_profile::load_command_profile_from_str(
            r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: arbitrary-wrapper}
forms:
  - id: run
    effects:
      - kind: set_execution_working_directory
        target: {kind: configured_path, sources: [], default_value: /opt}
      - kind: dispatch_command
        target: {kind: dispatch, command_literal: rm, argv_prefix: ['-f', victim]}
"#,
        )
        .unwrap();
        let mut profiles = ProfileRegistry::built_in().unwrap().profiles().to_vec();
        profiles.push(profile);
        let profiles = ProfileRegistry::from_profiles(profiles).unwrap();
        let mut runner = PassRunner::new();
        runner.register_request_transform_pass(ParseCommandPass);
        runner.register_session_transform_pass(ProjectTopLevelCommandsPass);
        runner.register_session_transform_pass(ResolveInvocationPass::new(profiles));
        runner.register_session_transform_pass(ComputeEffectiveCwdPass);
        let graph = SessionGraph::new();
        let summary = SessionSummary::default();
        let mut ctx = RunnerContext::new(sample_request(
            "arbitrary-wrapper > output; echo ok",
            "/tmp/project",
        ));
        runner.run(SessionView::new(&graph, &summary), &mut ctx);
        let wrapper = ctx.execution_unit_resolve_records().iter().find(|r| matches!(&r.result,
            caushell_profile::ResolveInvocationArtifactResult::Resolved(result) if result.normalized_command_name == "arbitrary-wrapper"
        )).expect("resolved arbitrary wrapper");
        assert_eq!(
            ctx.effective_cwd_for_node(&wrapper.source_node_id)
                .and_then(EffectiveCwd::as_known),
            Some("/tmp/project")
        );
        assert_eq!(
            ctx.execution_cwd_for_node(&wrapper.source_node_id)
                .and_then(EffectiveCwd::as_known),
            Some("/opt")
        );
        let child = ctx
            .execution_unit_resolve_records()
            .iter()
            .find(|r| r.depth == 1)
            .unwrap();
        assert_eq!(
            ctx.execution_cwd_for_node(&child.source_node_id)
                .and_then(EffectiveCwd::as_known),
            Some("/opt")
        );
        assert_eq!(ctx.known_request_exit_cwd(), Some("/tmp/project"));
    }

    #[test]
    fn compute_effective_cwd_keeps_subshell_cd_local() {
        let ctx = run_pass("(cd /tmp/project); rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Known("/".to_string()))
        );
        assert_eq!(
            ctx.request_exit_cwd(),
            Some(&EffectiveCwd::Known("/".to_string()))
        );
    }

    #[test]
    fn compute_effective_cwd_merges_control_flow_exit() {
        let ctx = run_pass("if false; then cd /tmp/project; fi; rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:2")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".to_string(),
                "/tmp/project".to_string()
            ]))
        );
        assert_eq!(
            ctx.request_exit_cwd(),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".to_string(),
                "/tmp/project".to_string()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_preserves_failure_branch_after_sequence_cd() {
        let ctx = run_pass("cd /no-such; rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".to_string(),
                "/no-such".to_string()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_uses_success_branch_after_and_cd() {
        let ctx = run_pass("cd /no-such && rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Known("/no-such".to_string()))
        );
    }

    #[test]
    fn compute_effective_cwd_merges_and_list_failure_after_sequence() {
        let ctx = run_pass("cd /no-such && true; rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:2")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".to_string(),
                "/no-such".to_string()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_carries_or_list_success_after_sequence() {
        let ctx = run_pass("cd / || echo fail; rm -rf etc", "/tmp/project");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Known("/tmp/project".into()))
        );
        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:2")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".into(),
                "/tmp/project".into()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_retains_or_rhs_until_cd_success_is_known() {
        let ctx = run_pass("cd /tmp/project || rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Known("/".into()))
        );
    }

    #[test]
    fn known_workspace_facts_do_not_imply_a_successful_cd() {
        let ctx = run_pass("cd /tmp/project; rm -rf etc", "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".into(),
                "/tmp/project".into()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_applies_function_expansion_exit_to_following_command() {
        let ctx = run_pass("f(){ cd /; }; f; rm -rf etc", "/tmp/project");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:2")),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".into(),
                "/tmp/project".into()
            ]))
        );
        assert_eq!(
            ctx.request_exit_cwd(),
            Some(&EffectiveCwd::KnownOneOf(vec![
                "/".into(),
                "/tmp/project".into()
            ]))
        );
    }

    #[test]
    fn compute_effective_cwd_marks_dynamic_cd_as_unknown_for_following_command() {
        let ctx = run_pass(r#"cd "$TARGET" && rm -rf etc"#, "/");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("command:sess-1:1:1")),
            Some(&EffectiveCwd::Unknown)
        );
    }

    #[test]
    fn compute_effective_cwd_applies_wrapper_cwd_anchor_to_dispatch_child() {
        let ctx = run_pass("env --chdir=/ rm -rf etc", "/tmp/project");

        assert_eq!(
            ctx.effective_cwd_for_node(&NodeId::new("derived-dispatch:sess-1:1:0:0")),
            Some(&EffectiveCwd::Known("/".to_string()))
        );
    }

    #[test]
    fn native_execution_directory_reaches_payloads_and_dispatches() {
        for command in [
            "npm -C /opt exec --call 'touch file'",
            "yarn --cwd /opt exec touch file",
        ] {
            let ctx = run_pass(command, "/tmp/project");
            let record = ctx
                .execution_unit_resolve_records()
                .iter()
                .find(|record| {
                    matches!(
                        &record.result,
                        caushell_profile::ResolveInvocationArtifactResult::Resolved(r)
                            if r.normalized_command_name == "touch"
                    )
                })
                .expect("expected modeled child invocation");
            assert_eq!(
                ctx.effective_cwd_for_node(&record.source_node_id),
                Some(&EffectiveCwd::Known("/opt".into())),
                "{command}: {record:#?}"
            );
        }
    }

    #[test]
    fn redirected_pipeline_execution_records_keep_the_control_flow_cwd() {
        let ctx = run_pass(
            "cat VERSION; cd /outside && ./run 2>&1 | tail -2",
            "/workspace",
        );
        for record in ctx
            .execution_unit_resolve_records()
            .iter()
            .filter(|r| r.rendered_command_text.starts_with("./run"))
        {
            assert_eq!(
                ctx.execution_cwd_for_node(&record.source_node_id),
                Some(&EffectiveCwd::Known("/outside".into())),
                "{}: {}",
                record.source_node_id.0,
                record.rendered_command_text
            );
        }
    }
}
