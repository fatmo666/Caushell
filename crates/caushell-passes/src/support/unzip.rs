use caushell_profile::{
    ArgumentBindingSource, BoundInvocation, EffectKind, ResolveInvocationArtifactResult,
};
use caushell_types::{
    DerivedPathRule, DerivedPathUnresolvedReason, PathResolution, PathTargetFact,
    PathTargetOperation,
};

pub(crate) fn ordinary_extraction(
    result: &ResolveInvocationArtifactResult,
) -> Option<&BoundInvocation> {
    let ResolveInvocationArtifactResult::Resolved(resolved) = result else {
        return None;
    };
    let bound = &resolved.bound;
    (resolved.normalized_command_name == "unzip"
        && bound.command_name.as_str() == "unzip"
        && bound.form_id.as_str() == "extract_archive"
        && !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && !bound.owned_option_flags.iter().any(|flag| {
            matches!(
                flag,
                ArgumentBindingSource::FollowingFlag { flag_name, .. } if flag_name.as_str() == "-:"
            )
        })
        && !bound
            .effects
            .iter()
            .any(|effect| effect.kind == EffectKind::ExecutePayload))
    .then_some(bound)
}

pub(crate) fn has_explicit_directory(bound: &BoundInvocation) -> bool {
    bound
        .applied_modifiers
        .iter()
        .any(|id| id.as_str() == "output_directory")
}

pub(crate) fn destinations(
    bound: &BoundInvocation,
    cwd: Option<&str>,
) -> Result<Vec<String>, String> {
    use super::config_tasks::decoded_task_arguments;
    let directory = decoded_task_arguments(bound, "output_directory")
        .ok_or("unresolved extraction directory")?;
    let base = match directory.as_slice() {
        [] => cwd.ok_or("unknown extraction cwd")?.to_owned(),
        [path] if path.starts_with('/') => path.clone(),
        [path] => format!("{}/{}", cwd.ok_or("unknown extraction cwd")?, path),
        _ => return Err("ambiguous extraction directory".into()),
    };
    let mut paths = vec![base.clone()];
    let flags = bound
        .owned_option_flags
        .iter()
        .filter_map(|flag| match flag {
            ArgumentBindingSource::FollowingFlag {
                flag_name,
                flag_span,
            } => Some((flag_name.as_str(), flag_span.start_byte)),
            _ => None,
        });
    let junk_paths = flags.clone().any(|(name, _)| name == "-j");
    let exclude = flags
        .filter_map(|(name, start)| (name == "-x").then_some(start))
        .min();
    let selectors = bound
        .bound_parameters
        .iter()
        .filter(|p| p.name.as_str() == "member_filters")
        .flat_map(|p| &p.values)
        .take_while(|v| {
            !matches!(v, caushell_profile::BoundValue::Argument {span, ..}
            if exclude.is_some_and(|cut| span.start_byte > cut))
        });
    if let Some(names) = decoded_task_arguments(bound, "member_filters") {
        for (name, _) in names.iter().zip(selectors) {
            let leaf = if junk_paths {
                name.rsplit('/').next().unwrap_or(name)
            } else {
                name
            };
            paths.push(format!("{base}/{leaf}"));
        }
    }
    Ok(paths)
}

pub(crate) const DESTINATION: &str = "archive_destination";

pub(crate) fn destination(fact: &PathTargetFact) -> bool {
    fact.operation == PathTargetOperation::Write && fact.slot_name == DESTINATION
}

pub(crate) fn directory_write(fact: &PathTargetFact) -> bool {
    fact.operation == PathTargetOperation::Write && fact.slot_name == "extraction_directory"
}

pub(crate) fn unknown_member_write(fact: &PathTargetFact) -> bool {
    fact.operation == PathTargetOperation::Write && unknown_members(&fact.lexical)
}

pub(crate) fn unknown_members(path: &PathResolution) -> bool {
    matches!(
        path,
        PathResolution::DerivedUnresolved {
            rule: DerivedPathRule::ArchiveMembers,
            reason: DerivedPathUnresolvedReason::UnknownArchiveMembers,
            ..
        }
    )
}
