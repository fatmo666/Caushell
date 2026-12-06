use caushell_profile::{
    CommandProfile, Effect, EffectKind, EffectTarget, ExecutionEnvironment, NativeConfigurationSyntax,
    ProfileRegistry, ProfileSourceKind, ProtectedAccountDefaults, ResidualKind,
    ResolveInvocationArtifactResult,
};
use caushell_runner::{
    ExecutionUnitOriginKind, ExecutionUnitResolveRecord, RunnerContext, SessionView,
};
use caushell_types::{CheckRequest, Evidence, EvidenceKind, RuleId, ShellKind};

use super::{ExpandedFrontierEntry, ProgramSourceContext};
use crate::passes::configuration_policy::observe_stock_initialization;

/// Dispatch the native loader declared by the selected Profile.
pub(super) fn resolve_native_configuration(
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &mut RunnerContext,
) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    let Some(profile) = registry.lookup(&resolved.normalized_command_name).profile else {
        return;
    };
    if profile.native_configuration == Some(NativeConfigurationSyntax::Git) {
        super::git::refresh(registry, session, request, entry, context, records, ctx);
    }
    if !profile.implicit_config_files.is_empty() {
        resolve_stock_initialization(profile, entry, ctx);
    }
}

/// Close a reviewed stock initializer only after observing its selected
/// location. Other bound effects, including shell redirections, are independent.
fn resolve_stock_initialization(
    profile: &CommandProfile,
    entry: &mut ExpandedFrontierEntry,
    ctx: &mut RunnerContext,
) {
    if entry.origin_kind != ExecutionUnitOriginKind::TopLevel || entry.shell_kind != ShellKind::Bash
    {
        return;
    }
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let bound = &mut resolved.bound;
    if profile.trust.source != ProfileSourceKind::BuiltIn
        || !bound.operation_semantics_unresolved
        || !bound.applied_modifiers.is_empty()
    {
        return;
    }
    let Some(command) = entry
        .parsed_scope
        .commands
        .get(entry.command_ref.command_index)
    else {
        return;
    };
    let [argument] = resolved.materialized_projection.invocation.args.as_slice() else {
        return;
    };
    if command.command_name.as_deref() != Some(resolved.normalized_command_name.as_str())
        || command.command_name_runtime_data
        || !command.prefix_assignments.is_empty()
        || argument.runtime_data
    {
        return;
    }

    for input in &profile.implicit_config_files {
        let Some(ProtectedAccountDefaults::StockInitialization {
            form,
            sole_argument,
            config_slot,
        }) = &input.protected_account_defaults
        else {
            continue;
        };
        if bound.form_id.as_str() != form || !sole_argument.contains(&argument.text) {
            continue;
        }
        let declared_gap =
            format!("form {form} declares unresolved tool-owned operation semantics");
        if !matches!(bound.residuals.as_slice(), [residual]
            if residual.kind == ResidualKind::UnboundControlSurface && residual.reason == declared_gap)
        {
            continue;
        }
        let default_config_effect = |effect: &Effect| {
            matches!(effect.kind, EffectKind::LoadConfig | EffectKind::WritePath)
                && matches!(&effect.target, EffectTarget::ConfiguredPath(path)
                    if matches!(path.sources.as_slice(), [source] if source.slot.as_str() == config_slot))
        };
        if ![EffectKind::LoadConfig, EffectKind::WritePath]
            .iter()
            .all(|kind| {
                bound
                    .effects
                    .iter()
                    .any(|effect| &effect.kind == kind && default_config_effect(effect))
            })
        {
            continue;
        }
        let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
        let Some(proof) = observe_stock_initialization(
            ctx,
            &environment,
            &input.sources,
            &entry.source_node_id.0,
            profile.primary_name(),
            &input.id,
        ) else {
            continue;
        };
        bound.residuals.clear();
        bound.operation_semantics_unresolved = false;
        bound
            .effects
            .retain(|effect| !default_config_effect(effect));
        ctx.add_evidence(Evidence {
            rule_id: RuleId::SelectionError,
            summary: proof.detail.clone(),
            kind: EvidenceKind::ToolConfigInput(proof),
        });
        break;
    }
}
