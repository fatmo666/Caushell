use std::path::Path;

use caushell_profile::{
    BoundInvocation, BoundParameter, CommandLookupDomain, DispatchCommandSource, DispatchTarget,
    Effect, EffectKind, EffectTarget, PathAccessKind, PathPurpose, ProfileRegistry, SemanticType,
    SemanticValueResolution, SlotName, ToolConventionPathTarget, ValueProjection, project_value,
};
use serde_json::Value;

use super::{ConfigurationFiles, append_write_path, decoded_task_arguments};
use crate::support::config_tasks::ManifestTaskDialect;

pub(super) fn updates_snapshots(bound: &BoundInvocation) -> bool {
    let has = |name: &str| bound.applied_modifiers.iter().any(|m| m.as_str() == name);
    bound.form_id.as_str() != "information" && has("update_snapshots") && !has("inspect_only")
}

pub(super) fn resolve_snapshots(
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut BoundInvocation,
) {
    let selectors = decoded_task_arguments(bound, "test_selectors").unwrap_or_default();
    if selectors.is_empty() || bound.applied_modifiers.iter().any(|m| m.as_str() == "related_tests") {
        append_write_path(bound, None, None);
        return;
    }
    for selector in selectors {
        let Some((source, snapshot)) = snapshot_paths(cwd, files, &selector) else {
            append_write_path(bound, None, None);
            continue;
        };
        for (path, convention) in [(source, "snapshot.inline"), (snapshot, "snapshot.external")] {
            let mut effect = Effect::new(EffectKind::WritePath);
            effect.target = EffectTarget::ToolConventionPath(ToolConventionPathTarget {
                path,
                convention: convention.into(),
                purpose: Some(PathPurpose::GenericOperand),
            });
            effect.path_access = Some(PathAccessKind::ContentOpen);
            bound.effects.push(effect);
        }
    }
}

fn snapshot_paths(
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    selector: &str,
) -> Option<(String, String)> {
    let path = Path::new(cwd?).join(selector);
    let source = path.to_str()?;
    if !files.find(source).ok()??.is_regular(files.view) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    let snapshot = path.parent()?.join("__snapshots__").join(format!("{name}.snap"));
    Some((source.to_owned(), snapshot.to_str()?.to_owned()))
}

pub(super) fn resolve_npx(registry: &ProfileRegistry, bound: &mut BoundInvocation) {
    if bound.form_id.as_str() != "exec_package" {
        return;
    }
    if let Some(name) = registered_bin(registry, bound, "package_specs") {
        // The package import and code execution effects still belong to npx.
        dispatch(bound, name, "exec_args");
    }
}

pub(super) fn yarn_binary(registry: &ProfileRegistry, bound: &BoundInvocation) -> Option<String> {
    if bound.form_id.as_str() != "package_script_or_install" {
        return None;
    }
    registered_bin(registry, bound, "arguments")
}

pub(super) fn resolve_yarn(
    registry: &ProfileRegistry,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut BoundInvocation,
) {
    let (Some(name), Some(cwd)) = (yarn_binary(registry, bound), cwd) else {
        return;
    };
    if has_project_script(files, cwd, &name) != Some(false) {
        return;
    }
    let Some(arguments) = parameter(bound, "arguments") else {
        return;
    };
    let mut forwarded =
        BoundParameter::new(SlotName::new("package_bin_args"), SemanticType::PlainValue);
    forwarded
        .values
        .extend(arguments.values.iter().skip(1).cloned());
    bound.bound_parameters.push(forwarded);
    bound
        .effects
        .retain(|effect| effect.kind != EffectKind::ExecuteConfigDefinedTask);
    dispatch(bound, name, "package_bin_args");
}

pub(super) fn resolve_pnpm(
    registry: &ProfileRegistry,
    cwd: Option<&str>,
    files: &mut ConfigurationFiles<'_>,
    bound: &mut BoundInvocation,
) {
    let binary = registered_bin(registry, bound, "script_name");
    if ManifestTaskDialect::for_invocation(bound).is_some()
        && let (Some(name), Some(cwd)) = (binary, cwd)
    {
        match has_project_script(files, cwd, &name) {
            Some(true) => return,
            Some(false) => {
                bound.effects.retain(|e| e.kind != EffectKind::ExecuteConfigDefinedTask);
                dispatch(bound, name, "script_args");
                return;
            }
            None => {}
        }
    }
    caushell_profile::mark_configuration_pending(bound, "package command is unresolved");
}

fn has_project_script(
    files: &mut ConfigurationFiles<'_>,
    cwd: &str,
    name: &str,
) -> Option<bool> {
    let path = Path::new(cwd).join("package.json");
    let manifest = files.find(path.to_str()?).ok()??;
    if !manifest.is_regular(files.view) {
        return None;
    }
    manifest.with_text(files.view, |text| {
        let value = serde_json::from_str::<Value>(text).ok()?;
        match value.as_object()?.get("scripts") {
            Some(scripts) => Some(scripts.as_object()?.contains_key(name)),
            None => Some(false),
        }
    })?
}

fn registered_bin(
    registry: &ProfileRegistry,
    bound: &BoundInvocation,
    slot: &str,
) -> Option<String> {
    let first = parameter(bound, slot)?.values.first()?;
    let SemanticValueResolution::Known(name) = project_value(&ValueProjection::Identity, first)?
    else {
        return None;
    };
    let profile = registry.lookup(&name).profile?;
    (profile
        .extensions
        .get("caushell.profile/npm_package_bin")?
        .as_str()?
        == name)
        .then_some(name)
}

fn parameter<'a>(bound: &'a BoundInvocation, slot: &str) -> Option<&'a BoundParameter> {
    bound
        .bound_parameters
        .iter()
        .find(|p| p.name.as_str() == slot)
}

fn dispatch(bound: &mut BoundInvocation, name: String, argv: &str) {
    let mut effect = Effect::new(EffectKind::DispatchCommand);
    effect.target = EffectTarget::Dispatch(DispatchTarget {
        lookup_domain: CommandLookupDomain::External,
        command: DispatchCommandSource::Literal(name),
        argv_prefix: Vec::new(),
        argv: vec![SlotName::new(argv)],
        argv_suffix: Vec::new(),
        environment: Vec::new(),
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
        stdout_to_parent: true,
        stdin_from_parent_when: Vec::new(),
        stdout_to_parent_when: Vec::new(),
    });
    bound.effects.push(effect);
}
