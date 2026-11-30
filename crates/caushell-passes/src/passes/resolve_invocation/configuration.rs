use caushell_profile::{NativeConfigurationSyntax, ProfileRegistry, ResolveInvocationArtifactResult};
use caushell_runner::{RunnerContext, SessionView};
use caushell_types::CheckRequest;

use super::{ExpandedFrontierEntry, ProgramSourceContext};

/// Dispatch the native loader declared by the selected Profile.
pub(super) fn resolve_native_configuration(
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    ctx: &mut RunnerContext,
) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &entry.result else {
        return;
    };
    let native = registry
        .lookup(&resolved.normalized_command_name)
        .profile
        .and_then(|profile| profile.native_configuration);
    if native == Some(NativeConfigurationSyntax::Git) {
        super::git::refresh(registry, session, request, entry, context, ctx);
    }
}
