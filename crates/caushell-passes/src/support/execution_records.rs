use std::collections::{BTreeMap, BTreeSet};

use caushell_graph::NodeId;
use caushell_profile::ResolveInvocationArtifactResult;
use caushell_runner::{ExecutionUnitResolveRecord, PendingMutation, RunnerContext};

#[derive(Debug, Clone, Copy)]
pub(crate) struct ExecutionResolveRecordRef<'a>(
    &'a ExecutionUnitResolveRecord,
    Option<&'a caushell_runner::EffectiveCwd>,
    Option<&'a caushell_runner::EffectiveCwd>,
);

impl<'a> ExecutionResolveRecordRef<'a> {
    /// Local source analysis with a base explicitly supplied by its caller.
    /// Graph-backed units use their own cwd evidence, including Unknown.
    pub(crate) fn relative_to_supplied_base(record: &'a ExecutionUnitResolveRecord) -> Self {
        Self(record, None, None)
    }

    pub(crate) fn cwd_options(&self, fallback: &'a str) -> Vec<Option<&'a str>> {
        match self.1 {
            None => vec![Some(fallback)],
            Some(cwd) => cwd
                .known_cwds()
                .into_iter()
                .map(Some)
                .chain((cwd.has_unknown() || !cwd.bounded_roots().is_empty()).then_some(None))
                .collect(),
        }
    }

    pub(crate) fn cwd_cases(&self, fallback: &'a str) -> Vec<caushell_runner::CwdPathContext<'a>> {
        match self.1 {
            None => vec![caushell_runner::CwdPathContext::Exact(fallback)],
            Some(cwd) => cwd.cases(),
        }
    }
    pub(crate) fn entry_cwd_cases(
        &self,
        fallback: &'a str,
    ) -> Vec<caushell_runner::CwdPathContext<'a>> {
        self.2.map_or_else(
            || vec![caushell_runner::CwdPathContext::Exact(fallback)],
            caushell_runner::EffectiveCwd::cases,
        )
    }
    pub(crate) fn source_node_id(&self) -> &'a NodeId {
        &self.0.source_node_id
    }

    pub(crate) fn variable_frame(
        &self,
    ) -> Option<(
        NodeId,
        caushell_runner::ExecutionUnitOriginKind,
        caushell_runner::ExecutionUnitOriginLocator,
    )> {
        (self.0.origin_kind != caushell_runner::ExecutionUnitOriginKind::TopLevel).then(|| {
            (
                self.0.parent_execution_node_id.clone(),
                self.0.origin_kind,
                self.0.origin_locator.clone(),
            )
        })
    }

    pub(crate) fn command_index(&self) -> usize {
        self.0.command_ref.command_index
    }

    pub(crate) fn static_input_cwd_unproven(&self) -> bool {
        self.0.inherited_scope.static_input_cwd_unproven
    }

    pub(crate) fn parsed_scope(&self) -> &'a std::sync::Arc<caushell_parse::ParsedCommandArtifact> {
        &self.0.parsed_scope
    }

    pub(crate) fn result(&self) -> &'a ResolveInvocationArtifactResult {
        &self.0.result
    }

    pub(crate) fn bindings(&self) -> &'a caushell_profile::SessionBindings {
        &self.0.bindings
    }

    pub(crate) fn environment(&self) -> super::ExecutionEnvironment<'a> {
        super::execution_environment(
            &self.0.bindings,
            &self.0.parsed_scope,
            &self.0.command_ref,
        )
    }

    pub(crate) fn command(&self) -> Option<&'a caushell_parse::CommandFact> {
        self.0
            .parsed_scope
            .commands
            .get(self.0.command_ref.command_index)
            .filter(|command| command.span == self.0.command_ref.span)
            .or_else(|| {
                self.0
                    .parsed_scope
                    .commands
                    .iter()
                    .find(|command| command.span == self.0.command_ref.span)
            })
    }
}

pub(crate) fn graph_backed_execution_resolve_records(
    ctx: &RunnerContext,
) -> Vec<ExecutionResolveRecordRef<'_>> {
    let staged_execution_unit_node_ids = staged_execution_unit_node_ids(ctx);
    ctx.execution_unit_resolve_records()
        .iter()
        .filter(|record| staged_execution_unit_node_ids.contains(&record.source_node_id))
        .map(|record| {
            ExecutionResolveRecordRef(
                record,
                Some(
                    ctx.execution_cwd_for_node(&record.source_node_id)
                        .unwrap_or(&caushell_runner::EffectiveCwd::Unknown),
                ),
                Some(
                    ctx.effective_cwd_for_node(&record.source_node_id)
                        .unwrap_or(&caushell_runner::EffectiveCwd::Unknown),
                ),
            )
        })
        .collect()
}

pub(crate) fn resolved_execution_records_for_local_analysis(
    ctx: &RunnerContext,
) -> Vec<ExecutionResolveRecordRef<'_>> {
    ctx.execution_unit_resolve_records()
        .iter()
        .map(|record| {
            ExecutionResolveRecordRef(
                record,
                Some(
                    ctx.execution_cwd_for_node(&record.source_node_id)
                        .unwrap_or(&caushell_runner::EffectiveCwd::Unknown),
                ),
                Some(
                    ctx.effective_cwd_for_node(&record.source_node_id)
                        .unwrap_or(&caushell_runner::EffectiveCwd::Unknown),
                ),
            )
        })
        .collect()
}

pub(crate) fn normalized_command_names_by_source_node(
    ctx: &RunnerContext,
) -> BTreeMap<NodeId, String> {
    graph_backed_execution_resolve_records(ctx)
        .into_iter()
        .filter_map(|record| {
            let ResolveInvocationArtifactResult::Resolved(resolved) = record.result() else {
                return None;
            };

            Some((
                record.source_node_id().clone(),
                resolved.normalized_command_name.clone(),
            ))
        })
        .collect()
}

fn staged_execution_unit_node_ids(ctx: &RunnerContext) -> BTreeSet<NodeId> {
    ctx.pending_mutations()
        .iter()
        .filter_map(|mutation| match mutation {
            PendingMutation::AddTopLevelCommandInvocation { node_id, .. }
            | PendingMutation::AddDerivedInvocation { node_id, .. } => Some(node_id.clone()),
            _ => None,
        })
        .collect()
}
