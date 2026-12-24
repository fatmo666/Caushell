use caushell_profile::{ArgumentBindingSource, ExecutionEnvironment, ResolvedInvocationArtifact};
use caushell_types::{
    PathTargetAccess, SemanticResolution, StateOperation, StateOperationDomain, StateOperationKind,
};

use super::{
    BoundInvocation, Effect, EffectKind, ExecutionResolveRecordRef, Expansion, NamespaceResolver,
    ToolConfigOptionEvidence, content_sha256,
};
use crate::path::collect_redirection_path_fact;
use crate::support::{config_tasks::decoded_task_arguments, redirection_parent_command_index};

pub(super) fn startup_file(
    original: &ResolvedInvocationArtifact,
    record: ExecutionResolveRecordRef<'_>,
) -> Option<String> {
    let bound = &original.bound;
    if bound.form_id.as_str() == "information"
        || bound.operation_semantics_unresolved
        || original.materialized_projection.shell_expansion_unresolved
        || bound
            .applied_modifiers
            .iter()
            .any(|id| id.as_str() == "peer_verification")
    {
        return None;
    }
    // Wget's startup scan stops at the first --config or --no-config.
    let selection = bound
        .owned_option_flags
        .iter()
        .filter_map(|flag| match flag {
            ArgumentBindingSource::FollowingFlag {
                flag_name,
                flag_span,
                ..
            } if matches!(flag_name.as_str(), "--config" | "--no-config") => {
                Some((flag_span.start_byte, flag_name.as_str()))
            }
            _ => None,
        })
        .min_by_key(|(position, _)| *position);
    match selection {
        Some((_, "--config")) => {
            return decoded_task_arguments(bound, "config_operand")?
                .into_iter()
                .next();
        }
        Some(_) => return None,
        None => {}
    }
    let environment = ExecutionEnvironment::for_command(record.bindings(), record.command()?);
    if let Some(path) = environment
        .scalar("WGETRC")
        .ok()?
        .filter(|path| !path.is_empty())
    {
        return Some(path.to_owned());
    }
    let home = environment.scalar("HOME").ok()??;
    (!home.is_empty()).then(|| format!("{}/.wgetrc", home.trim_end_matches('/')))
}

pub(super) fn verification_disabled(
    expansion: &mut Expansion<'_>,
    path: &str,
    record: ExecutionResolveRecordRef<'_>,
    home: Option<&str>,
) -> Option<bool> {
    // Wget accepts a file named "-" rather than treating it as standard input.
    let path = if path == "-" { "./-" } else { path };
    let (path, bytes) = expansion.observe_file(path, true).ok()?;
    if truncated_before_start(expansion, record, home, &path) {
        return None;
    }
    let mut last = None;
    for (i, line) in std::str::from_utf8(&bytes).ok()?.lines().enumerate() {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let key = key.trim_ascii_end().replace(['-', '_'], "");
        if key.eq_ignore_ascii_case("checkcertificate") {
            let value = value.trim_ascii();
            let disabled = match value.to_ascii_lowercase().as_str() {
                "on" | "yes" | "1" => false,
                "off" | "no" | "0" | "quiet" => true,
                _ => return None,
            };
            last = Some((i + 1, value, disabled));
        }
    }
    let (line, value, disabled) = last?;
    expansion.evidence.options.push(ToolConfigOptionEvidence {
        path,
        line,
        order: expansion.evidence.options.len(),
        option: "check_certificate".into(),
        argument_sha256: Some(content_sha256(value.as_bytes())),
    });
    Some(disabled)
}

fn truncated_before_start(
    expansion: &Expansion<'_>,
    record: ExecutionResolveRecordRef<'_>,
    home: Option<&str>,
    path: &str,
) -> bool {
    let Some(cwd) = expansion.cwd else {
        return false;
    };
    let parsed = record.parsed_scope();
    let mut namespace = NamespaceResolver::new(expansion.view.clone());
    parsed
        .redirections
        .iter()
        .enumerate()
        .any(|(index, redirect)| {
            if !matches!(redirect.operator.as_deref(), Some(">" | ">|" | "&>"))
                || redirection_parent_command_index(parsed, redirect)
                    != Some(record.command_index())
            {
                return false;
            }
            let Some(target) = collect_redirection_path_fact(
                redirect,
                index,
                cwd,
                home,
                Some(record.bindings()),
                parsed.shell_kind,
            ) else {
                return false;
            };
            let Some(spelling) = target.resolution.concrete_path() else {
                return false;
            };
            matches!(namespace.resolve(spelling, PathTargetAccess::Follow).0,
            SemanticResolution::Resolved { value } if value.concrete_path() == Some(path))
        })
}

pub(super) fn record_disabled_verification(bound: &mut BoundInvocation) {
    let mut effect = Effect::new(EffectKind::StateOperation);
    effect.state_operation = Some(StateOperation {
        domain: StateOperationDomain::ConnectionVerification,
        operation: StateOperationKind::Control,
        resource: None,
    });
    bound.effects.push(effect);
}
