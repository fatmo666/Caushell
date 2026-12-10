use std::path::Path;

use caushell_profile::{
    BoundInvocation, BoundParameter, CommandLookupDomain, DispatchCommandSource, DispatchTarget,
    Effect, EffectKind, EffectTarget, ProfileRegistry, SemanticType, SemanticValueResolution,
    SlotName, ValueProjection, project_value,
};
use serde_json::Value;

use super::ConfigurationFiles;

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
    let path = Path::new(cwd).join("package.json");
    let Some(path) = path.to_str() else {
        return;
    };
    let Ok(Some(manifest)) = files.find(path) else {
        return;
    };
    if !manifest.is_regular(files.view)
        || manifest.with_text(files.view, |text| {
            serde_json::from_str::<Value>(text).is_ok_and(|value| {
                value.is_object()
                    && value.get("scripts").is_none_or(|scripts| {
                        scripts
                            .as_object()
                            .is_some_and(|scripts| !scripts.contains_key(&name))
                    })
            })
        }) != Some(true)
    {
        return;
    }
    // Yarn runs a matching project script before it looks for a dependency binary.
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
