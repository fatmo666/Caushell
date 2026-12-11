//! Declarative configured-path resolution. Only argv and supplied cwd/home are
//! inspected; no filesystem/configuration discovery or process probing occurs.
use caushell_profile::{
    BoundInvocation, ConfiguredPathMissing, ConfiguredPathTarget, EnvironmentValueRef,
    SemanticValueResolution, SessionValue, ValueProjection, project_value,
};
use caushell_types::PathResolution;

use super::normalize::{join_shell_path, normalize_shell_path};

pub(crate) struct ConfiguredPathResolution {
    pub resolution: PathResolution,
    pub spelling: Option<String>,
    pub cwd_dependent: bool,
    pub implicit_incidental_cache: bool,
}

fn last_value(
    invocation: &BoundInvocation,
    slot: &str,
    projection: &ValueProjection,
) -> Option<SemanticValueResolution> {
    invocation
        .bound_parameters
        .iter()
        .filter(|parameter| parameter.name.as_str() == slot)
        .flat_map(|parameter| parameter.semantic_values())
        .filter_map(|value| caushell_profile::project_semantic_value(projection, value))
        .last()
}

fn unknown(text: impl Into<String>) -> PathResolution {
    PathResolution::UnsupportedDynamicText { text: text.into() }
}

/// Python-style expandvars may expand even shell-quoted literal data. This does
/// not evaluate command substitution or shell syntax. Without a tool environment
/// fact, preserve uncertainty instead of reading the guard's own environment.
fn contains_environment_reference(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(character) = chars.next() {
        if character == '$'
            && chars
                .clone()
                .next()
                .is_some_and(|next| next == '{' || next == '_' || next.is_alphanumeric())
        {
            return true;
        }
    }
    false
}

fn expand_path_text(
    text: &str,
    expand_environment: bool,
    expand_user: bool,
    home: Option<&str>,
) -> Result<String, PathResolution> {
    // Empty tool configuration is not evidence for the caller's directory.
    // Native tools differ (error, default, or literal empty prefix); none of
    // those meanings can be supplied by generic lexical normalization.
    if text.is_empty() {
        return Err(unknown(
            "empty configured path has no declared path semantics",
        ));
    }
    if expand_environment && contains_environment_reference(text) {
        return Err(unknown(format!(
            "tool environment expansion is unresolved: {text}"
        )));
    }
    if expand_user && text.starts_with('~') {
        if text == "~" || text.starts_with("~/") {
            let Some(home) = home.filter(|home| home.starts_with('/')) else {
                return Err(PathResolution::HomeUnavailable { text: text.into() });
            };
            return Ok(format!("{home}{}", &text[1..]));
        }
        return Err(unknown(format!(
            "named-user home expansion is unresolved: {text}"
        )));
    }
    Ok(text.into())
}

fn absolute_spelling(path: &str, cwd: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", cwd.trim_end_matches('/'))
    }
}

fn concrete(text: &str, cwd: &str) -> (PathResolution, bool) {
    let relative = !text.starts_with('/');
    let path = if relative {
        join_shell_path(cwd, text)
    } else {
        normalize_shell_path(text)
    };
    (PathResolution::Concrete { path }, relative)
}

fn input_parent_family(
    invocation: &BoundInvocation,
    target: &ConfiguredPathTarget,
    cwd: &str,
) -> Option<ConfiguredPathResolution> {
    if target.fallback_parent_slots.is_empty() {
        return None;
    }
    let mut roots = std::collections::BTreeSet::new();
    let mut cwd_dependent = false;
    for slot in &target.fallback_parent_slots {
        for value in invocation
            .bound_parameters
            .iter()
            .filter(|parameter| parameter.name == *slot)
            .flat_map(|parameter| parameter.semantic_values())
        {
            let selected = match value {
                caushell_profile::SemanticValueRef::Original(source) => {
                    project_value(&ValueProjection::Identity, source)
                }
                caushell_profile::SemanticValueRef::Projected { value, .. } => {
                    Some(value.resolution.clone())
                }
            };
            let Some(SemanticValueResolution::Known(text)) = selected else {
                return Some(ConfiguredPathResolution {
                    spelling: None,
                    resolution: unknown("input-parent output family has an unresolved input"),
                    cwd_dependent: true,
                    implicit_incidental_cache: false,
                });
            };
            // Materialized argv is data: do not expand it a second time. Resolve
            // dot/.. first, then take the parent (unlike textual prefix rules).
            let (path, dependent) = concrete(&text, cwd);
            cwd_dependent |= dependent;
            let path = path.concrete_path().unwrap();
            let parent = path
                .rsplit_once('/')
                .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
                .unwrap_or("/");
            if let Some(suffix) = &target.fallback_parent_suffix {
                // Preserve ordered dot/link traversal until namespace resolution.
                let raw = if text.starts_with('/') {
                    text.clone()
                } else {
                    format!("{cwd}/{text}")
                };
                let raw_parent = raw.rsplit_once('/').map(|(p, _)| p).unwrap_or("/");
                roots.insert(format!("{}/{suffix}", raw_parent.trim_end_matches('/')));
            } else {
                roots.insert(parent.to_string());
            }
        }
    }
    if roots.is_empty() {
        return Some(ConfiguredPathResolution {
            spelling: None,
            resolution: unknown("input-parent output family has no statically known input"),
            cwd_dependent: false,
            implicit_incidental_cache: false,
        });
    }
    Some(ConfiguredPathResolution {
        spelling: None,
        resolution: PathResolution::BoundedPathSet {
            roots: roots.into_iter().collect(),
            may_escape: false,
        },
        cwd_dependent,
        implicit_incidental_cache: false,
    })
}

pub(crate) fn resolve_configured_path(
    invocation: &BoundInvocation,
    target: &ConfiguredPathTarget,
    cwd: &str,
    home: Option<&str>,
    record: Option<crate::support::ExecutionResolveRecordRef<'_>>,
) -> Option<ConfiguredPathResolution> {
    if target.only_when_sources_absent {
        // Unknown/provided operands suppress the supplemental default just as
        // known operands do. Their own effects remain responsible for them.
        if target.sources.iter().any(|source| {
            last_value(invocation, source.slot.as_str(), &source.projection).is_some()
        }) {
            return None;
        }
        if invocation.operation_semantics_unresolved || !invocation.residuals.is_empty() {
            return Some(ConfiguredPathResolution {
                spelling: None,
                resolution: unknown("source absence cannot be proved for an incomplete invocation"),
                cwd_dependent: true,
                implicit_incidental_cache: false,
            });
        }
    }
    let selected = target
        .sources
        .iter()
        .find_map(|source| last_value(invocation, source.slot.as_str(), &source.projection))
        .or_else(|| {
            target
                .environment
                .as_ref()
                .and_then(|env| crate::support::environment_default(env, record))
        });
    if selected.is_none() && target.require_stable_home_for_fallback {
        use EnvironmentValueRef::{Absent, Present};
        let unchanged = record.is_some_and(|record| match record.environment().value("HOME") {
            Absent => true, // No home-relative default when HOME is unset.
            Present(SessionValue::ExactScalar(value) | SessionValue::RuntimeProduced { value, .. }) =>
                value.is_empty() || (value.starts_with('/') && Some(value.as_str()) == home),
            _ => false,
        });
        if !unchanged {
            return Some(ConfiguredPathResolution {
                spelling: None,
                resolution: unknown("effective HOME may redirect the default cache"),
                cwd_dependent: true,
                implicit_incidental_cache: false,
            });
        }
    }
    let selected = selected.or_else(|| {
        target.environment_fallbacks.iter().find_map(|source| {
            crate::support::environment_default(&source.environment, record).map(|value| {
                match (value, &source.suffix) {
                    (SemanticValueResolution::Known(directory), Some(suffix)) => {
                        SemanticValueResolution::Known(format!(
                            "{}/{suffix}",
                            directory.trim_end_matches('/')
                        ))
                    }
                    (value, _) => value,
                }
            })
        })
    })
        .or_else(|| {
            target
                .shell_variable
                .as_ref()
                .and_then(|source| crate::support::shell_variable_default(source, record))
        })
        .or_else(|| {
            target
                .default_value
                .as_ref()
                .map(|value| SemanticValueResolution::Known(value.clone()))
        });
    let Some(selected) = selected else {
        if let Some(family) = input_parent_family(invocation, target, cwd) {
            return Some(family);
        }
        return match target.missing {
            ConfiguredPathMissing::Skip => None,
            missing => Some(ConfiguredPathResolution {
                spelling: None,
                resolution: unknown(
                    "configured path depends on undiscovered configuration/defaults",
                ),
                cwd_dependent: false,
                implicit_incidental_cache: missing == ConfiguredPathMissing::IncidentalCache,
            }),
        };
    };
    let SemanticValueResolution::Known(text) = selected else {
        return Some(ConfiguredPathResolution {
            spelling: None,
            resolution: unknown(format!(
                "explicit configured path is unresolved: {selected:?}"
            )),
            cwd_dependent: true,
            implicit_incidental_cache: false,
        });
    };
    let result = expand_path_text(&text, target.expand_environment, target.expand_user, home)
        .and_then(|text| {
            if !text.starts_with('/') && target.unresolved_relative_base {
                return Err(unknown(
                    "relative configured path requires an undiscovered root",
                ));
            }
            if target.unresolved_relative_base && text.split('/').any(|component| component == "..") {
                return Err(unknown(
                    "configured path with a parent component has no declared normalization semantics",
                ));
            }
            // An absolute destination is independent of rootdir and cwd.
            if text.starts_with('/') || target.relative_to.is_none() {
                return Ok((absolute_spelling(&text, cwd), !text.starts_with('/')));
            }
            let anchor = target.relative_to.as_ref().unwrap();
            let (root, parent) =
                match last_value(invocation, anchor.slot.as_str(), &ValueProjection::Identity) {
                    Some(value) => (value, false),
                    None => match anchor.fallback_parent_slot.as_ref().and_then(|slot| {
                        last_value(invocation, slot.as_str(), &ValueProjection::Identity)
                    }) {
                        Some(value) => (value, true),
                        None => (
                            anchor
                                .environment
                                .as_ref()
                                .and_then(|source| {
                                    crate::support::environment_default(source, record)
                                })
                                .or_else(|| {
                                    anchor
                                        .default_value
                                        .as_ref()
                                        .map(|v| SemanticValueResolution::Known(v.clone()))
                                })
                                .ok_or_else(|| {
                                    unknown(
                                        "relative configured path has no statically known anchor",
                                    )
                                })?,
                            false,
                        ),
                    },
                };
            let SemanticValueResolution::Known(root) = root else {
                return Err(unknown(format!(
                    "configured path anchor is unresolved: {root:?}"
                )));
            };
            let root = expand_path_text(&root, !parent && anchor.expand_environment, false, home)?;
            let cwd_dependent = !root.starts_with('/');
            let spelling = absolute_spelling(&root, cwd);
            let root = if parent {
                spelling.rsplit_once('/')
                    .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
                    .unwrap_or("/")
            } else {
                &spelling
            };
            Ok((absolute_spelling(&text, root), cwd_dependent))
        });
    let (resolution, spelling, cwd_dependent) = match result {
        Ok((spelling, cwd_dependent)) => (
            PathResolution::Concrete { path: normalize_shell_path(&spelling) },
            Some(spelling),
            cwd_dependent,
        ),
        Err(unknown) => (unknown, None, true),
    };
    Some(ConfiguredPathResolution {
        resolution,
        spelling,
        cwd_dependent,
        implicit_incidental_cache: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use caushell_parse::parse_command;
    use caushell_profile::{
        BoundValue, EffectTarget, ImplicitInputSource, InvocationRuntimeContext, ProfileRegistry,
        ResolveInvocationResult, load_command_profile_from_str, resolve_invocation,
    };
    use caushell_types::{RuntimeArgumentDomain, ShellKind};

    const PROFILE: &str = r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: configured-tool}
forms:
  - id: run
    effects:
      - kind: write_path
        target:
          kind: configured_path
          sources:
            - {slot: output, projection: {kind: identity}}
            - {slot: overrides, projection: {kind: key_value, key: path, separator: '='}}
modifiers:
  - id: output
    matcher: {kind: any_flag, flags: ['--output']}
    parameters:
      - {name: output, semantic: {kind: plain_value}, binding: {kind: following_matched_flag, operand_mode: next_arg}, cardinality: optional_many}
  - id: overrides
    matcher: {kind: any_flag, flags: ['--ini']}
    parameters:
      - {name: overrides, semantic: {kind: plain_value}, binding: {kind: following_matched_flag, operand_mode: next_arg}, cardinality: optional_many}
"#;

    fn bound(command: &str) -> (BoundInvocation, ConfiguredPathTarget) {
        let registry =
            ProfileRegistry::from_profiles(vec![load_command_profile_from_str(PROFILE).unwrap()])
                .unwrap();
        let parsed = parse_command(command, ShellKind::Bash).unwrap();
        let ResolveInvocationResult::Resolved(resolved) = resolve_invocation(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new(),
        ) else {
            panic!("{command}")
        };
        let EffectTarget::ConfiguredPath(target) = &resolved.bound.effects[0].target else {
            panic!()
        };
        (resolved.bound.clone(), target.clone())
    }

    #[test]
    fn supplemental_defaults_require_proven_absence_not_unresolved_values() {
        let (empty, mut target) = bound("configured-tool");
        target.only_when_sources_absent = true;
        target.default_value = Some(".".into());
        assert_eq!(
            resolve_configured_path(&empty, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path(),
            Some("/work")
        );
        for command in [
            "configured-tool --output ./file",
            "configured-tool --output \"$unknown\"",
            "configured-tool --output ./src/*",
        ] {
            let (provided, _) = bound(command);
            assert!(
                resolve_configured_path(&provided, &target, "/work", None, None).is_none(),
                "{command}"
            );
        }
        let mut incomplete = empty;
        incomplete.operation_semantics_unresolved = true;
        assert!(
            resolve_configured_path(&incomplete, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path()
                .is_none()
        );
    }

    #[test]
    fn missing_unknown_and_inapplicable_are_distinct() {
        let (bound, mut target) = bound("configured-tool --ini unrelated=anything");
        assert!(resolve_configured_path(&bound, &target, "/work", None, None).is_none());
        target.purpose = Some(caushell_profile::PathPurpose::IncidentalCache);
        target.missing = ConfiguredPathMissing::Unknown;
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert!(path.resolution.concrete_path().is_none());
        assert!(!path.implicit_incidental_cache); // Purpose alone is not a bypass.
        target.missing = ConfiguredPathMissing::IncidentalCache;
        assert!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .implicit_incidental_cache
        );
    }

    #[test]
    fn empty_explicit_paths_and_relative_anchors_never_become_cwd_or_defaults() {
        let (bound, mut target) = bound("configured-tool --output '' --ini path=/work/fallback");
        target.default_value = Some("/work/default".into());
        let untouched = bound.clone();
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert!(matches!(
            path.resolution,
            PathResolution::UnsupportedDynamicText { .. }
        ));
        assert!(!path.implicit_incidental_cache);
        assert_eq!(bound, untouched);
        target.sources.clear();
        target.default_value = Some("child".into());
        target.relative_to = Some(caushell_profile::ConfiguredPathAnchor {
            slot: caushell_profile::SlotName::new("output"),
            expand_environment: false,
            fallback_parent_slot: None,
            environment: None,
            default_value: Some("/work/default-anchor".into()),
        });
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert!(matches!(
            path.resolution,
            PathResolution::UnsupportedDynamicText { .. }
        ));
    }

    #[test]
    fn explicit_unknown_does_not_fall_back_to_a_lower_source_or_default() {
        let (bound, mut target) =
            bound("configured-tool --output \"$UNKNOWN\" --ini path=/work/safe");
        target.missing = ConfiguredPathMissing::IncidentalCache;
        target.purpose = Some(caushell_profile::PathPurpose::IncidentalCache);
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert!(path.resolution.concrete_path().is_none());
        assert!(!path.implicit_incidental_cache);
        target.missing = ConfiguredPathMissing::Skip;
        target.default_value = Some("safe-default".into());
        assert!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path()
                .is_none()
        );
    }

    #[test]
    fn last_applicable_value_wins_without_mutating_source_arguments() {
        let (bound, target) = bound(
            "configured-tool --ini path=/outside --ini path=/work/cache --ini unrelated=value",
        );
        let original = bound.clone();
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert_eq!(path.resolution.concrete_path(), Some("/work/cache"));
        assert_eq!(bound, original);
    }

    #[test]
    fn configured_paths_consume_projected_semantics_not_original_encoded_argv() {
        let (mut bound, target) =
            bound("configured-tool --output 'encoded:/wrong' --ini path=/fallback");
        let parameter = bound
            .bound_parameters
            .iter_mut()
            .find(|p| p.name.as_str() == "output")
            .unwrap();
        parameter.projected_values = Some(vec![caushell_profile::ProjectedSemanticValue {
            path_domain: None,
            source_index: 0,
            preserves_source: false,
            resolution: SemanticValueResolution::Known("/outside/a'$VAR".into()),
        }]);
        let original = bound.clone();
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert_eq!(path.resolution.concrete_path(), Some("/outside/a'$VAR"));
        assert_eq!(bound, original);
        bound
            .bound_parameters
            .iter_mut()
            .find(|p| p.name.as_str() == "output")
            .unwrap()
            .projected_values
            .as_mut()
            .unwrap()[0]
            .resolution = SemanticValueResolution::Unknown(
            caushell_profile::ProjectionUnknownReason::DynamicArgument,
        );
        assert!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path()
                .is_none()
        );
    }

    #[test]
    fn tool_expansion_is_opt_in_and_literal_argv_is_not_shell_source() {
        let (bound, mut target) = bound("configured-tool --output '/work/$TOKEN*'");
        assert_eq!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path(),
            Some("/work/$TOKEN*")
        );
        target.expand_environment = true;
        assert!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path()
                .is_none()
        );
    }

    #[test]
    fn runtime_operand_bounds_do_not_become_substring_bounds_or_cache_defaults() {
        let (mut bound, mut target) = bound("configured-tool --ini path=/work/cache");
        bound.bound_parameters[0].values = vec![BoundValue::ImplicitInput {
            source: ImplicitInputSource::StdinData,
            origin: None,
            domain: Some(RuntimeArgumentDomain::PathSet {
                roots: vec!["/work".into()],
                may_escape: false,
                basename_suffix: None,
                no_adjacent_slashes: false,
                dot_relative_components: false,
                execdir_leaf: false,
            }),
        }];
        target.missing = ConfiguredPathMissing::IncidentalCache;
        target.purpose = Some(caushell_profile::PathPurpose::IncidentalCache);
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert!(matches!(
            path.resolution,
            PathResolution::UnsupportedDynamicText { .. }
        ));
        assert!(!path.implicit_incidental_cache);
    }

    #[test]
    fn input_parent_fallback_normalizes_then_bounds_every_input() {
        let (bound, mut target) =
            bound("configured-tool --output a/../x --output /outside/y --output '/work/$LITERAL'");
        target.sources.clear();
        target.fallback_parent_slots = vec![caushell_profile::SlotName::new("output")];
        let untouched = bound.clone();
        let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
        assert_eq!(
            path.resolution,
            PathResolution::BoundedPathSet {
                roots: vec!["/outside".into(), "/work".into()],
                may_escape: false
            }
        );
        assert!(path.cwd_dependent);
        assert_eq!(bound, untouched);
        target.default_value = Some("/cache".into());
        assert_eq!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution
                .concrete_path(),
            Some("/cache")
        );
    }

    #[test]
    fn input_parent_fallback_keeps_unknown_input_and_environment_unknown() {
        for command in [
            "configured-tool",
            "configured-tool --output \"$SOURCE\"",
            "configured-tool --output *.py",
            "configured-tool --output ~/a.py",
        ] {
            let (bound, mut target) = bound(command);
            target.sources.clear();
            target.fallback_parent_slots = vec![caushell_profile::SlotName::new("output")];
            let path = resolve_configured_path(&bound, &target, "/work", None, None).unwrap();
            assert!(
                matches!(
                    path.resolution,
                    PathResolution::UnsupportedDynamicText { .. }
                ),
                "{command}: {:?}",
                path.resolution
            );
        }
        let (bound, mut target) = bound("configured-tool --output a.py");
        target.sources.clear();
        target.fallback_parent_slots = vec![caushell_profile::SlotName::new("output")];
        target.environment = Some(caushell_profile::EnvironmentValueSource {
            name: "FIXTURE_CACHE".into(),
            empty_is_unset: true,
        });
        assert!(matches!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution,
            PathResolution::UnsupportedDynamicText { .. }
        ));
    }

    #[test]
    fn input_parent_fallback_uses_projected_semantics_not_raw_prefix_text() {
        let (mut bound, mut target) = bound("configured-tool --output tag:/outside/a.py");
        target.sources.clear();
        target.fallback_parent_slots = vec![caushell_profile::SlotName::new("output")];
        // A structured semantic slot can have a different value than its raw
        // source operand. Reuse the semantic view, not a second text parser.
        bound.bound_parameters[0].projected_values =
            Some(vec![caushell_profile::ProjectedSemanticValue {
                path_domain: None,
                source_index: 0,
                preserves_source: false,
                resolution: SemanticValueResolution::Known("/outside/a.py".into()),
            }]);
        assert_eq!(
            resolve_configured_path(&bound, &target, "/work", None, None)
                .unwrap()
                .resolution,
            PathResolution::BoundedPathSet {
                roots: vec!["/outside".into()],
                may_escape: false
            }
        );
    }
}
