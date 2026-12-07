use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as JsonValue;

use crate::raw::{
    RawBindingSpec, RawCardinality, RawCatastrophicEffectMetadata, RawCatastrophicSemanticClass,
    RawCommandIdentity, RawCommandProfile, RawDefaultSubcommandBehavior, RawDerivedPathRule,
    RawDerivedPathSource, RawDispatchKind, RawEffect, RawEffectKind, RawEffectTarget,
    RawEndpointKind, RawEndpointUsage, RawFlagOperandMode, RawForm, RawHostRiskEffectMetadata,
    RawHostRiskSemanticClass, RawImplicitInput, RawImplicitInputSource, RawInProcessCodeLoadKind,
    RawInteractiveEscapeCapability, RawInteractiveEscapeSurface, RawInteractiveEscapeSurfaceKind,
    RawModifier, RawModifierConstraint, RawModifierMatcher, RawMutationScopeKind,
    RawOptionMatchingPolicy, RawOptionPrefixPolicy, RawOptionScopePolicy, RawOsFamily,
    RawPackageLocatorKind, RawPackageManagerKind, RawParameter, RawPathPurpose, RawPathRole,
    RawPayloadLanguage, RawPayloadSource, RawPlatformConstraints, RawProcessTargetKind,
    RawProfileSourceKind, RawProfileTrustMetadata, RawProfileTrustTier, RawRepositoryOperationKind,
    RawRepositoryWorktreePathSet, RawRuntimeFeature, RawSelectorExpr, RawSemanticType,
    RawShellFamily, RawStreamContract, RawStreamInputMode, RawStreamOutputMode,
    RawStructuredValueContext, RawSubcommandNode, RawSubcommandTree, RawValueConstraint,
    RawValueMatcher,
};
use crate::{
    BindingSpec, Cardinality, CatastrophicEffectMetadata, CatastrophicSemanticClass,
    CommandIdentity, CommandName, CommandProfile, CommandRefSemantic, DefaultSubcommandBehavior,
    DerivedPathSource, DerivedPathTarget, DispatchKind, DispatchTarget, Effect, EffectKind,
    EffectTarget, EndpointKind, EndpointSemantic, EndpointUsage, ExtensionMap, FlagName,
    FlagOperandMode, Form, FormId, HostRiskEffectMetadata, HostRiskSemanticClass, ImplicitInput,
    ImplicitInputSource, InProcessCodeLoadSemantic, Modifier, ModifierConstraint, ModifierId,
    ModifierMatcher, MutationScopeTarget, OptionMatchingPolicy, OptionPrefixPolicy,
    OptionScopePolicy, OsFamily, PackageLocatorKind, PackageLocatorSemantic, PackageManagerKind,
    Parameter, PathPurpose, PathRole, PathSemantic, PayloadLanguage, PayloadSemantic,
    PayloadSource, PlatformConstraints, ProcessTargetKind, ProcessTargetSemantic,
    ProfileSourceKind, ProfileTrustMetadata, ProfileTrustTier, RuntimeFeature, SelectorExpr,
    SelectorPredicate, SemanticType, ShellFamily, SlotName, StreamContract, StreamInputMode,
    StreamOutputMode, StructuredValueContext, StructuredValueSemantic, SubcommandNode,
    SubcommandTree, ToolConventionPathTarget, ValueConstraint, ValueMatcher,
};
use caushell_types::{
    InteractiveEscapeCapability, InteractiveEscapeSurfaceKind, RepositoryWorktreePathSet,
};

const PROFILE_DSL_VERSION: &str = "caushell.profile/v1alpha1";
const PROFILE_KIND: &str = "command_profile";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    InvalidPathList(String),
    EmptyIdentifier { field: &'static str },
    InvalidDslVersion(String),
    InvalidProfileKind(String),
    InvalidRegexPattern(String),
    DuplicateAlias(String),
    DuplicateFormId(String),
    DuplicateModifierId(String),
    DuplicateParameterName(String),
    DuplicateSubcommandNameOrAlias(String),
    MissingInteractiveEscapeSurface,
    UnexpectedInteractiveEscapeSurface,
    MissingRepositoryOperation,
    UnexpectedRepositoryOperation,
    InvalidDatabaseOperation(String),
    InvalidStateOperation(String),
    InvalidEndpointInputScope(String),
    InvalidTerminalSessionOperation(String),
    InvalidShellJobOperation(String),
    InvalidSelectionFailureEffects(String),
    InvalidExtensionKey(String),
    InvalidOptionScope(String),
    InvalidArgumentRegion(String),
    InvalidPositionalGroup(String),
    InvalidPositionalFilter(String),
    InvalidValueProjection(String),
    InvalidConfiguredPath(String),
    InvalidPathAccess(String),
    InvalidPathScope(String),
    InvalidStructuredProjection(String),
    InvalidArgumentFileRule(String),
    InvalidPayloadProjection(String),
    InvalidStdoutRecords(String),
    InvalidStdoutScalar(String),
    InvalidStreamGrowth(String),
    InvalidVariableTarget(String),
    InvalidDispatchOverride(String),
    InvalidLookupDomain(String),
    InvalidImplicitConfig(String),
    InvalidConfigurationFiles(String),
}

pub fn normalize_command_profile(raw: RawCommandProfile) -> Result<CommandProfile, NormalizeError> {
    if raw.native_variable_writes.is_some() && raw.read_only_control_surface {
        return Err(NormalizeError::InvalidOptionScope(
            "native variable writers cannot declare a read-only control surface".into(),
        ));
    }
    if raw.dsl_version != PROFILE_DSL_VERSION {
        return Err(NormalizeError::InvalidDslVersion(raw.dsl_version));
    }

    if raw.kind != PROFILE_KIND {
        return Err(NormalizeError::InvalidProfileKind(raw.kind));
    }

    let identity = normalize_identity(raw.identity)?;
    let argument_files = raw
        .argument_files
        .into_iter()
        .map(|rule| {
            ensure_non_empty(&rule.prefix, "argument_files.prefix")?;
            let mut possible_effects = Vec::new();
            for kind in rule.possible_effects {
                let kind = match kind {
                    RawEffectKind::ReadPath => EffectKind::ReadPath,
                    RawEffectKind::WritePath => EffectKind::WritePath,
                    RawEffectKind::DeletePath => EffectKind::DeletePath,
                    _ => {
                        return Err(NormalizeError::InvalidArgumentFileRule(
                            "argument file effects must be filesystem reads/writes/deletions with unknown targets".into(),
                        ));
                    }
                };
                if !possible_effects.contains(&kind) {
                    possible_effects.push(kind);
                }
            }
            if possible_effects.is_empty() {
                return Err(NormalizeError::InvalidArgumentFileRule(
                    "argument file effects cannot be empty".into(),
                ));
            }
            Ok(crate::ArgumentFileRule {
                prefix: rule.prefix,
                possible_effects,
            })
        })
        .collect::<Result<Vec<_>, NormalizeError>>()?;
    let forms = normalize_forms(raw.forms)?;
    let selection_failure_effects = raw
        .selection_failure_effects
        .into_iter()
        .map(normalize_effect)
        .collect::<Result<Vec<_>, _>>()?;
    if selection_failure_effects
        .iter()
        .any(|effect| !matches!(effect.target, EffectTarget::None))
    {
        return Err(NormalizeError::InvalidSelectionFailureEffects(
            "selection_failure_effects must not reference unbound operands".into(),
        ));
    }
    let modifiers = normalize_modifiers(raw.modifiers)?;
    if (raw.option_environment.is_some() || raw.archive_extraction.is_some())
        && (raw.option_scope != crate::RawOptionScopePolicy::PermutedOptions
            || raw.subcommands.is_some())
    {
        return Err(NormalizeError::InvalidOptionScope(
            "native option input requires a flat permuted_options grammar".into(),
        ));
    }
    if raw.option_environment.as_ref().is_some_and(|input| {
        let mut seen = BTreeSet::new();
        input.names().any(|name| {
            name.is_empty()
                || !seen.insert(name)
                || !name.bytes().enumerate().all(|(index, byte)| {
                    byte == b'_' || byte.is_ascii_alphabetic() || (index > 0 && byte.is_ascii_digit())
                })
        })
    }) {
        return Err(NormalizeError::InvalidOptionScope(
            "option_environment requires distinct environment variable names".into(),
        ));
    }
    if raw.option_environment.as_ref().is_some_and(|input| {
        input.syntax == crate::OptionEnvironmentSyntax::GnuTar && !input.additional_names.is_empty()
    }) {
        return Err(NormalizeError::InvalidOptionScope(
            "GNU tar accepts a single inherited option variable".into(),
        ));
    }
    let mut environment_inputs = Vec::new();
    let mut environment_names = BTreeSet::new();
    let declared_names = declared_parameter_names(&forms, &modifiers, &BTreeSet::new());
    for input in raw.environment_inputs {
        let parameter = normalize_parameter(crate::RawParameter {
            name: input.name,
            semantic: input.semantic,
            binding: crate::RawBindingSpec::RemainingArgs,
            value_projection: None,
            structured_projection: input.structured_projection,
            cardinality: Some(crate::RawCardinality::OptionalOne),
            value_constraints: Vec::new(),
            extensions: Default::default(),
        })?;
        if !matches!(
            parameter.semantic,
            crate::SemanticType::PlainValue | crate::SemanticType::Payload(_)
        ) || declared_names.contains(parameter.name.as_str())
            || !environment_names.insert(parameter.name.as_str().to_owned())
            || input
                .unless_modifiers
                .iter()
                .any(|id| !modifiers.iter().any(|m| m.id.as_str() == id))
        {
            return Err(NormalizeError::InvalidStructuredProjection(
                "invalid environment input semantic, name or modifier".into(),
            ));
        }
        if input.unless_native_variant.as_deref().is_some_and(|variant| {
            variant.is_empty()
                || variant.len() > 128
                || !variant.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                })
        }) {
            return Err(NormalizeError::InvalidStructuredProjection(
                "environment input native variant requires a bounded identifier".into(),
            ));
        }
        if let Some(grammar) = &parameter.structured_projection {
            if grammar.branches.iter().any(|branch| {
                branch.unless_parameter_matches.is_some()
                    || branch
                        .requires_modifiers
                        .iter()
                        .chain(&branch.unless_modifiers)
                        .chain(branch.unless_modifier.iter())
                        .any(|id| !modifiers.iter().any(|m| m.id == *id))
            }) {
                return Err(NormalizeError::InvalidStructuredProjection("environment input branches require declared modifiers and no cross-parameter conditions".into()));
            }
            for target in grammar
                .branches
                .iter()
                .filter_map(|b| b.target.as_ref())
                .chain(grammar.fallback.iter())
            {
                if !target.sources.is_empty()
                    || declared_names.contains(target.name.as_str())
                    || !matches!(
                        target.semantic,
                        SemanticType::PlainValue | SemanticType::Payload(_)
                    )
                    || !environment_names.insert(target.name.as_str().to_owned())
                {
                    return Err(NormalizeError::InvalidStructuredProjection(
                        "environment input targets must be unique and source-local".into(),
                    ));
                }
            }
        }
        environment_inputs.push(crate::types::EnvironmentInput {
            name: parameter.name,
            environment: normalize_environment_source(input.environment)?,
            semantic: parameter.semantic,
            require_observation: input.require_observation,
            structured_projection: parameter.structured_projection,
            unless_modifiers: input
                .unless_modifiers
                .into_iter()
                .map(ModifierId::new)
                .collect(),
            unless_native_variant: input.unless_native_variant,
        });
    }
    validate_effect_input_contracts(&forms, &modifiers)?;
    validate_stdout_records(&forms, &modifiers)?;
    validate_stdout_scalars(&forms)?;
    let option_matching = normalize_option_matching(raw.option_matching);
    let option_prefixes = match raw.option_prefixes {
        RawOptionPrefixPolicy::DashOnly => OptionPrefixPolicy::DashOnly,
        RawOptionPrefixPolicy::DashAndPlus => OptionPrefixPolicy::DashAndPlus,
    };
    let subcommands = raw
        .subcommands
        .map(|tree| normalize_subcommand_tree(tree, option_matching))
        .transpose()?;
    if let Some(tree) = &subcommands {
        fn validate_environment_names(
            nodes: &[SubcommandNode],
            names: &BTreeSet<String>,
        ) -> Result<(), NormalizeError> {
            for node in nodes {
                if declared_parameter_names(&node.forms, &node.modifiers, &BTreeSet::new())
                    .iter()
                    .any(|name| names.contains(name))
                {
                    return Err(NormalizeError::InvalidStructuredProjection(
                        "environment input collides with a subcommand slot".into(),
                    ));
                }
                validate_environment_names(&node.children, names)?;
            }
            Ok(())
        }
        validate_environment_names(&tree.roots, &environment_names)?;
    }
    let option_scope = normalize_option_scope(raw.option_scope);
    let option_operand_matcher = raw
        .option_operand_matcher
        .map(
            |raw| -> Result<crate::OptionOperandMatcher, NormalizeError> {
                let matcher = normalize_value_matcher(raw)?;
                let regex = match &matcher {
                    ValueMatcher::RegexPattern(pattern) => Some(
                        crate::CompiledOperandRegex::compile(pattern)
                            .map_err(|e| NormalizeError::InvalidOptionScope(e.to_string()))?,
                    ),
                    _ => None,
                };
                Ok(crate::OptionOperandMatcher { matcher, regex })
            },
        )
        .transpose()?;
    if option_operand_matcher.is_some()
        && (option_scope == OptionScopePolicy::AllArguments
            || !raw.argument_regions.is_empty()
            || subcommands.is_some())
    {
        return Err(NormalizeError::InvalidOptionScope(
            "option_operand_matcher requires a flat leading_options or permuted_options grammar"
                .into(),
        ));
    }
    let exact_option_words = raw
        .exact_option_words
        .into_iter()
        .map(FlagName::new)
        .collect::<Vec<_>>();
    let trailing_option_words = raw
        .trailing_option_words
        .into_iter()
        .map(FlagName::new)
        .collect::<Vec<_>>();
    if raw.dash_dash_before_operand
        && (trailing_option_words.is_empty() || option_prefixes != OptionPrefixPolicy::DashOnly)
    {
        return Err(NormalizeError::InvalidOptionScope(
            "dash_dash_before_operand requires dash-only leading and trailing options".into(),
        ));
    }
    if !trailing_option_words.is_empty() {
        if option_scope != OptionScopePolicy::LeadingOptions
            || !raw.argument_regions.is_empty()
            || subcommands.is_some()
            || !raw.dispatch_overrides.is_empty()
        {
            return Err(NormalizeError::InvalidOptionScope(
                "trailing_option_words requires a flat leading_options grammar".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for word in &trailing_option_words {
            if !seen.insert(word)
                || !modifiers
                    .iter()
                    .any(|m| m.matcher.flag_names().contains(word))
            {
                return Err(NormalizeError::InvalidOptionScope(
                    "trailing_option_words must contain unique declared option names".into(),
                ));
            }
        }
    }
    if !exact_option_words.is_empty() && !raw.argument_regions.is_empty() {
        return Err(NormalizeError::InvalidOptionScope(
            "exact_option_words requires scoped option ownership, not argument_regions".into(),
        ));
    }
    validate_option_scope(
        option_scope,
        option_matching,
        &modifiers,
        &forms,
        &exact_option_words,
    )?;
    let native_argv_effect_envelope = match (raw.native_argv_read_envelope, raw.native_argv_effect_envelope) {
        (true, Some(_)) => return Err(NormalizeError::InvalidOptionScope("declare either the legacy read contract or the typed effect contract, not both".into())),
        (true, None) => Some(caushell_types::NativeArgvEffectEnvelope::ContentRead),
        (false, contract) => contract,
    };
    if let Some(contract) = native_argv_effect_envelope {
        if !raw.read_only_control_surface || raw.native_variable_writes.is_some() {
            return Err(NormalizeError::InvalidOptionScope("native_argv_effect_envelope requires an explicitly reviewed read_only_control_surface".into()));
        }
        if !raw.implicit_config_files.is_empty()
            || raw.configuration_files.is_some() || raw.native_configuration.is_some()
            || !raw.dispatch_overrides.is_empty()
            || forms.iter().any(|f| f.effects.iter().any(|e| !crate::native_effect_contract_allows_effect(contract,e))
                || f.parameters.iter().any(|p| !crate::native_effect_envelope::native_effect_contract_allows_parameter(contract,p))
                || f.implicit_inputs.iter().any(|i| i.source!=ImplicitInputSource::StdinData || i.semantic!=SemanticType::PlainValue))
            || modifiers.iter().any(|m| m.effects.iter().any(|e| !crate::native_effect_contract_allows_effect(contract,e))
                || m.parameters.iter().any(|p| !crate::native_effect_envelope::native_effect_contract_allows_parameter(contract,p)))
        {
            return Err(NormalizeError::InvalidOptionScope("native_argv_effect_envelope does not admit configuration, dispatch, unreviewed annotations or effects/parameters outside its declared class".into()));
        }
    }
    if raw.read_only_control_surface {
        let query_effect = |effect: &Effect| {
            (matches!(
                effect.kind,
                EffectKind::ReadPath
                    | EffectKind::TargetPath
                    | EffectKind::ConsumeStdin
                    | EffectKind::TransformData
            ) || effect.kind == EffectKind::NetworkEndpoint
                && native_argv_effect_envelope.is_some_and(|c| c.queries_network()))
                && effect.catastrophic.semantic_class.is_none()
                && effect.host_risk.semantic_class.is_none()
        };
        if subcommands.is_some()
            || raw.option_environment.is_some()
            || raw.archive_extraction.is_some()
            || !environment_inputs.is_empty()
            || !raw.argument_regions.is_empty()
            || !argument_files.is_empty()
            || !selection_failure_effects.is_empty()
            || forms.iter().any(|form| {
                form.operation_semantics_unresolved
                    || !form.payload_projections.is_empty()
                    || form.effects.iter().any(|effect| !query_effect(effect))
            })
            || modifiers
                .iter()
                .any(|modifier| modifier.effects.iter().any(|effect| !query_effect(effect)))
        {
            return Err(NormalizeError::InvalidOptionScope(
                "read_only_control_surface requires a flat, fully read-only native grammar without opaque operations, argument files or payload execution".into(),
            ));
        }
    }
    let argument_regions = raw
        .argument_regions
        .into_iter()
        .map(|region| {
            Ok(crate::ArgumentRegion {
                id: region.id,
                start_flags: region.start_flags,
                terminators: region
                    .terminators
                    .into_iter()
                    .map(|t| crate::ArgumentRegionTerminator {
                        value: t.value,
                        preceding: t.preceding,
                    })
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, NormalizeError>>()?;
    validate_argument_regions(
        &argument_regions,
        &forms,
        &modifiers,
        option_scope,
        option_matching,
        subcommands.is_some(),
        raw.opaque_on_unresolved,
    )?;
    let argument_control_vocabulary =
        raw.argument_control_vocabulary
            .map(|v| crate::ArgumentControlVocabulary {
                unmodeled_words: v.unmodeled_words,
                unmodeled_short_clusters: v.unmodeled_short_clusters,
                operand_free_short_clusters: v.operand_free_short_clusters,
                positional_boundary_words: v.positional_boundary_words,
                rejects_positionals_after_action: v.rejects_positionals_after_action,
            });
    if let Some(vocabulary) = &argument_control_vocabulary {
        let declarations = crate::argument_regions::operand_declarations(&modifiers, &forms)
            .map_err(NormalizeError::InvalidArgumentRegion)?;
        if argument_regions.is_empty()
            || vocabulary
                .unmodeled_words
                .iter()
                .any(|w| !w.starts_with('-') || w.len() < 2 || w.chars().any(char::is_whitespace))
            || vocabulary
                .unmodeled_short_clusters
                .iter()
                .any(|s| s.is_empty() || !s.bytes().all(|c| c.is_ascii_alphabetic()))
            || vocabulary.operand_free_short_clusters.iter().any(|s| {
                s.is_empty()
                    || !s.bytes().all(|c| {
                        c.is_ascii_alphabetic()
                            && declarations.get(&format!("-{}", char::from(c))) == Some(&None)
                    })
            })
            || vocabulary.positional_boundary_words.iter().any(|word| {
                !modifiers
                    .iter()
                    .any(|m| m.matcher.flag_names().iter().any(|f| f.as_str() == word))
            })
        {
            return Err(NormalizeError::InvalidArgumentRegion(
                "argument_control_vocabulary requires argument_regions and nonempty dash controls"
                    .into(),
            ));
        }
    }
    if let Some(tree) = &subcommands {
        validate_subcommand_argument_regions(&tree.roots)?;
    }
    validate_option_prefixes(option_prefixes, &modifiers, &forms)?;
    if let Some(tree) = &subcommands {
        validate_subcommand_option_prefixes(option_prefixes, &tree.roots)?;
    }
    validate_configured_path_references(&forms, &modifiers, &environment_names, &BTreeSet::new())?;
    if let Some(tree) = &subcommands {
        let names = declared_parameter_names(&forms, &modifiers, &environment_names);
        let modifier_names = modifiers
            .iter()
            .map(|modifier| modifier.id.as_str().to_string())
            .collect();
        validate_subcommand_configured_paths(&tree.roots, &names, &modifier_names)?;
    }

    let mut dispatch_overrides = Vec::new();
    let mut override_words = BTreeSet::new();
    for rule in raw.dispatch_overrides {
        let mut paths = BTreeSet::new();
        for path in &rule.subcommand_paths {
            if path.len() != rule.subcommand_depth
                || path
                    .iter()
                    .any(|name| name.is_empty() || name.contains('\0'))
                || !paths.insert(path)
            {
                return Err(NormalizeError::InvalidDispatchOverride(
                    "subcommand paths must be unique, match the declared depth and contain nonempty, NUL-free names".into(),
                ));
            }
        }
        if subcommands.is_none()
            || option_scope != OptionScopePolicy::LeadingOptions
            || rule.first_arguments.is_empty()
            || rule.forms.is_empty()
        {
            return Err(NormalizeError::InvalidDispatchOverride(
                "dispatch overrides require leading_options, a subcommand tree, first arguments and forms".into(),
            ));
        }
        for word in &rule.first_arguments {
            if word.is_empty()
                || word.contains('\0')
                || !override_words.insert((rule.subcommand_depth, word.clone()))
            {
                return Err(NormalizeError::InvalidDispatchOverride(
                    "first arguments must be nonempty, NUL-free and unique at each depth".into(),
                ));
            }
        }
        let override_forms = normalize_forms(rule.forms)?;
        let override_modifiers = normalize_modifiers(rule.modifiers)?;
        if override_modifiers
            .iter()
            .any(|m| modifiers.iter().any(|root| root.id == m.id))
        {
            return Err(NormalizeError::InvalidDispatchOverride(
                "override modifiers must not duplicate root modifier ids".into(),
            ));
        }
        let mut inherited_modifiers = modifiers.clone();
        inherited_modifiers.extend(override_modifiers.iter().cloned());
        let override_option_scope = normalize_option_scope(rule.option_scope);
        validate_option_scope(
            override_option_scope,
            option_matching,
            &override_modifiers,
            &override_forms,
            &[],
        )?;
        validate_effect_input_contracts(&override_forms, &inherited_modifiers)?;
        validate_stdout_records(&override_forms, &inherited_modifiers)?;
        validate_stdout_scalars(&override_forms)?;
        validate_configured_path_references(
            &override_forms,
            &inherited_modifiers,
            &environment_names,
            &BTreeSet::new(),
        )?;
        if declared_parameter_names(&override_forms, &override_modifiers, &BTreeSet::new())
            .iter()
            .any(|name| environment_names.contains(name))
        {
            return Err(NormalizeError::InvalidDispatchOverride(
                "override slots collide with an environment input".into(),
            ));
        }
        dispatch_overrides.push(crate::DispatchOverride {
            subcommand_depth: rule.subcommand_depth,
            subcommand_paths: rule.subcommand_paths,
            first_arguments: rule.first_arguments,
            forms: override_forms,
            modifiers: override_modifiers,
            option_scope: override_option_scope,
        });
    }

    validate_implicit_configs(&raw.implicit_config_files, &forms)?;
    if let Some(contract) = &raw.configuration_files {
        let invalid = |detail: &str| NormalizeError::InvalidConfigurationFiles(detail.into());
        let modifier = modifiers
            .iter()
            .find(|m| m.id.as_str() == contract.modifier)
            .ok_or_else(|| invalid("configuration_files.modifier is not declared"))?;
        if !modifier.parameters.iter().any(|p| {
            p.name.as_str() == contract.operand
                && matches!(
                    p.binding,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::NextArg
                    }
                )
        }) {
            return Err(invalid(
                "configuration_files.operand must name a next_arg parameter of its modifier",
            ));
        }
        if contract.implicit_search.as_ref().is_some_and(|id| {
            !raw.implicit_config_files
                .iter()
                .any(|input| &input.id == id)
        }) {
            return Err(invalid(
                "configuration_files.implicit_search is not declared",
            ));
        }
        if contract.syntax == crate::ConfigurationSyntax::Apt
            && (option_scope != OptionScopePolicy::LeadingOptions
                || subcommands.is_none()
                || !dispatch_overrides.is_empty()
                || contract.implicit_search.is_some()
                || modifier.matcher.flag_names().is_empty()
                || modifier
                    .matcher
                    .flag_names()
                    .iter()
                    .any(|f| !matches!(f.as_str(), "-c" | "--config-file")))
        {
            return Err(invalid(
                "APT configuration requires native leading subcommands and config-file options; search order belongs to the native loader",
            ));
        }
        if contract.syntax == crate::ConfigurationSyntax::Curl
            && (option_scope != OptionScopePolicy::PermutedOptions
                || subcommands.is_some()
                || !dispatch_overrides.is_empty())
        {
            return Err(invalid(
                "configuration_files requires a flat permuted_options grammar",
            ));
        }
    }
    Ok(CommandProfile {
        word_context: raw.word_context,
        identity,
        trust: normalize_trust(raw.trust),
        platform: normalize_platform(raw.platform),
        argument_files,
        environment_inputs,
        option_environment: raw.option_environment,
        native_path_stdout: raw.native_path_stdout,
        archive_extraction: raw.archive_extraction,
        implicit_config_files: raw.implicit_config_files,
        configuration_files: raw.configuration_files,
        native_configuration: raw.native_configuration,
        native_variable_writes: raw.native_variable_writes,
        argument_regions,
        argument_control_vocabulary,
        selection_failure_effects,
        opaque_on_unresolved: raw.opaque_on_unresolved,
        read_only_control_surface: raw.read_only_control_surface,
        native_argv_effect_envelope,
        forms,
        modifiers,
        option_scope,
        option_matching,
        option_prefixes,
        exact_option_words,
        trailing_option_words,
        dash_dash_before_operand: raw.dash_dash_before_operand,
        option_operand_matcher,
        subcommands,
        dispatch_overrides,
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn validate_implicit_configs(
    inputs: &[crate::ImplicitConfigFile],
    forms: &[Form],
) -> Result<(), NormalizeError> {
    let invalid = |detail: &str| NormalizeError::InvalidImplicitConfig(detail.into());
    let mut ids = BTreeSet::new();
    if inputs.len() > 16 {
        return Err(invalid("implicit_config_files exceeds 16 searches"));
    }
    for input in inputs {
        if input.id.is_empty() || !ids.insert(&input.id) || input.id.contains('\0') {
            return Err(invalid(
                "implicit_config_files requires unique nonempty ids",
            ));
        }
        if input.sources.is_empty() || input.sources.len() > 32 {
            return Err(invalid(
                "implicit_config_files requires 1..32 ordered sources",
            ));
        }
        if let Some(crate::ProtectedAccountDefaults::StockInitialization {
            form,
            sole_argument,
            config_slot,
        }) = &input.protected_account_defaults
        {
            let sources_are_supported = match input.sources.as_slice() {
                [crate::ImplicitConfigSource::AccountHome { .. }] => true,
                [
                    crate::ImplicitConfigSource::EnvironmentDirectory {
                        suffix,
                        unless_environment_set: None,
                        selection_requires_version: false,
                        ..
                    },
                    crate::ImplicitConfigSource::AccountHome { suffix: fallback },
                ] => suffix == fallback,
                _ => false,
            };
            if !sources_are_supported
                || !forms.iter().any(|entry| entry.id.as_str() == form && entry.operation_semantics_unresolved)
                || config_slot.is_empty()
                || config_slot.contains('\0')
                || sole_argument.is_empty()
                || sole_argument.len() > 32
                || sole_argument.iter().any(|argument| argument.is_empty() || argument.contains('\0'))
            {
                return Err(invalid(
                    "stock initialization requires a home source (optionally selected by environment first), an unresolved root form, a configuration slot and literal arguments",
                ));
            }
        }
        let env_name = |name: &str| {
            let mut chars = name.chars();
            matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        for source in &input.sources {
            let suffix = match source {
                crate::ImplicitConfigSource::EnvironmentDirectory {
                    name,
                    suffix,
                    unless_environment_set,
                    ..
                } => {
                    if !env_name(name)
                        || unless_environment_set
                            .as_deref()
                            .is_some_and(|name| !env_name(name))
                    {
                        return Err(invalid(
                            "implicit_config_files contains an invalid environment name",
                        ));
                    }
                    suffix
                }
                crate::ImplicitConfigSource::AccountHome { suffix }
                | crate::ImplicitConfigSource::WorkingDirectory { suffix } => suffix,
            };
            if suffix.is_empty()
                || suffix.starts_with('/')
                || suffix.contains('\0')
                || suffix.split('/').any(|part| part == "..")
            {
                return Err(invalid(
                    "implicit_config_files suffix must be a nonempty relative path without parent traversal",
                ));
            }
        }
        let disable = &input.disabled_by_first_argument;
        if disable.words.len() + disable.prefixes.len() > 128
            || disable
                .words
                .iter()
                .chain(&disable.prefixes)
                .any(|word| word.is_empty() || word.contains('\0'))
        {
            return Err(invalid(
                "implicit_config_files disable words must be nonempty (at most 128)",
            ));
        }
    }
    Ok(())
}

fn validate_argument_regions(
    regions: &[crate::ArgumentRegion],
    forms: &[Form],
    modifiers: &[Modifier],
    scope: OptionScopePolicy,
    matching: OptionMatchingPolicy,
    has_subcommands: bool,
    opaque_on_unresolved: bool,
) -> Result<(), NormalizeError> {
    let invalid = |reason: &str| NormalizeError::InvalidArgumentRegion(reason.into());
    if !regions.is_empty()
        && (scope != OptionScopePolicy::AllArguments
            || matching != OptionMatchingPolicy::ExactNames
            || has_subcommands
            || !opaque_on_unresolved)
    {
        return Err(invalid(
            "argument_regions requires a root exact_names/all_arguments grammar without subcommands and opaque_on_unresolved: true",
        ));
    }
    let mut ids = BTreeSet::new();
    let mut starts = BTreeSet::new();
    let declarations = if regions.is_empty() {
        BTreeMap::new()
    } else {
        crate::argument_regions::operand_declarations(modifiers, forms)
            .map_err(NormalizeError::InvalidArgumentRegion)?
    };
    for region in regions {
        if region.id.is_empty() || !ids.insert(region.id.as_str()) {
            return Err(invalid("argument_regions must have unique nonempty ids"));
        }
        if region.start_flags.is_empty() || region.terminators.is_empty() {
            return Err(invalid(
                "argument_regions must declare openers and terminators",
            ));
        }
        for flag in &region.start_flags {
            if !flag.starts_with('-')
                || flag.len() < 2
                || flag == "--"
                || flag.contains('=')
                || flag.chars().any(char::is_whitespace)
                || !starts.insert(flag.as_str())
                || declarations.contains_key(flag)
            {
                return Err(invalid(
                    "region openers must be distinct exact options, not ordinary option declarations",
                ));
            }
        }
        let mut delimiters = BTreeSet::new();
        for terminator in &region.terminators {
            if terminator.value.is_empty()
                || !delimiters.insert(terminator.value.as_str())
                || terminator.preceding.as_ref().is_some_and(String::is_empty)
            {
                return Err(invalid("region delimiters must be unique and nonempty"));
            }
        }
    }
    for parameter in forms
        .iter()
        .flat_map(|form| &form.parameters)
        .chain(modifiers.iter().flat_map(|modifier| &modifier.parameters))
    {
        if let BindingSpec::ArgumentRegionCommand(id) | BindingSpec::ArgumentRegionArgs(id) =
            &parameter.binding
        {
            if !ids.contains(id.as_str()) {
                return Err(invalid("binding references an undeclared argument region"));
            }
        }
    }
    Ok(())
}

fn validate_subcommand_argument_regions(nodes: &[SubcommandNode]) -> Result<(), NormalizeError> {
    for node in nodes {
        // Regions currently describe an entire root CLI grammar. Reject a
        // dangling child binding rather than silently treating it as absent.
        validate_argument_regions(
            &[],
            &node.forms,
            &node.modifiers,
            node.option_scope,
            node.option_matching,
            false,
            false,
        )?;
        validate_subcommand_argument_regions(&node.children)?;
    }
    Ok(())
}

fn declared_parameter_names(
    forms: &[Form],
    modifiers: &[Modifier],
    inherited: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut names = inherited.clone();
    names.extend(
        forms
            .iter()
            .flat_map(|form| &form.parameters)
            .chain(modifiers.iter().flat_map(|modifier| &modifier.parameters))
            .map(|parameter| parameter.name.as_str().to_string()),
    );
    for parameter in forms
        .iter()
        .flat_map(|f| &f.parameters)
        .chain(modifiers.iter().flat_map(|m| &m.parameters))
    {
        if let Some(projection) = &parameter.structured_projection {
            names.extend(
                projection
                    .branches
                    .iter()
                    .filter_map(|b| b.target.as_ref())
                    .chain(projection.fallback.iter())
                    .map(|t| t.name.as_str().to_string()),
            );
        }
    }
    for projection in forms.iter().flat_map(|form| &form.payload_projections) {
        names.extend(
            [&projection.reads, &projection.writes, &projection.deletes]
                .map(|slot| slot.as_str().to_string()),
        );
        names.extend(
            projection
                .moves
                .iter()
                .map(|slot| slot.as_str().to_string()),
        );
    }
    names
}

fn validate_configured_path_references(
    forms: &[Form],
    modifiers: &[Modifier],
    inherited: &BTreeSet<String>,
    inherited_modifiers: &BTreeSet<String>,
) -> Result<(), NormalizeError> {
    // Validate declarations once at load time, not during each guard check.
    let names = declared_parameter_names(forms, modifiers, inherited);
    validate_structured_projection_references(forms, modifiers, inherited, inherited_modifiers)?;
    validate_payload_projection_references(forms, modifiers, inherited)?;
    let mut modifier_names = inherited_modifiers.clone();
    modifier_names.extend(
        modifiers
            .iter()
            .map(|modifier| modifier.id.as_str().to_string()),
    );
    for effect in forms
        .iter()
        .flat_map(|form| &form.effects)
        .chain(modifiers.iter().flat_map(|modifier| &modifier.effects))
    {
        if let EffectTarget::DerivedPath(target) = &effect.target
            && matches!(
                target.rule,
                caushell_types::DerivedPathRule::PrefixDirectory
                    | caushell_types::DerivedPathRule::FileNamePrefix
            )
        {
            if target.rule == caushell_types::DerivedPathRule::FileNamePrefix {
                if let DerivedPathSource::ToolConventionRoot { convention } = &target.source {
                    if !forms.iter().flat_map(|f| &f.effects).chain(modifiers.iter().flat_map(|m| &m.effects)).any(|e| matches!(&e.target, EffectTarget::ToolConventionPath(root) if root.convention == *convention)) {
                        return Err(NormalizeError::InvalidConfiguredPath(format!("undeclared filename-prefix convention: {convention}")));
                    }
                }
            }
            for source in std::iter::once(&target.source).chain(target.root.iter()) {
                if let DerivedPathSource::Slot(slot) = source
                    && !names.contains(slot.as_str())
                {
                    return Err(NormalizeError::InvalidConfiguredPath(format!(
                        "undeclared directory-prefix source slot: {}",
                        slot.as_str()
                    )));
                }
            }
        }
        if let Some(crate::PathScope::Subtree {
            escape_modifiers,
            narrowing_modifiers,
        }) = &effect.path_scope
        {
            for modifier in escape_modifiers.iter().chain(narrowing_modifiers) {
                if !modifier_names.contains(modifier.as_str()) {
                    return Err(NormalizeError::InvalidPathScope(format!(
                        "undeclared traversal scope modifier: {}",
                        modifier.as_str()
                    )));
                }
            }
        }
        if let EffectTarget::Dispatch(target) = &effect.target {
            if let crate::DispatchCommandSource::WhitespaceArgv(slot)
            | crate::DispatchCommandSource::CommandString { slot, .. } = &target.command
            {
                if !names.contains(slot.as_str()) {
                    return Err(NormalizeError::InvalidStructuredProjection(format!(
                        "undeclared encoded-argv slot: {}",
                        slot.as_str()
                    )));
                }
            }
            for slot in &target.unset_environment {
                if !names.contains(slot.as_str()) {
                    return Err(NormalizeError::InvalidConfiguredPath(format!(
                        "undeclared environment-removal slot: {}",
                        slot.as_str()
                    )));
                }
            }
            for modifier in target
                .clear_environment_when
                .iter()
                .chain(&target.unknown_environment_when)
                .chain(&target.stdin_from_parent_when)
                .chain(&target.stdout_to_parent_when)
                .chain(
                    target
                        .unset_environment_when
                        .iter()
                        .map(|unset| &unset.modifier),
                )
            {
                if !modifier_names.contains(modifier.as_str()) {
                    return Err(NormalizeError::InvalidConfiguredPath(format!(
                        "undeclared environment-reset modifier: {}",
                        modifier.as_str()
                    )));
                }
            }
        }
        if let EffectTarget::NetworkListener(listener) = &effect.target {
            for scalar in std::iter::once(&listener.host)
                .chain(listener.port.iter())
                .chain(listener.unix_socket.iter())
                .chain(listener.inherited_fd.iter())
            {
                if !names.contains(scalar.slot.as_str()) {
                    return Err(NormalizeError::InvalidConfiguredPath(format!(
                        "undeclared listener slot: {}",
                        scalar.slot.as_str()
                    )));
                }
            }
        }
        let EffectTarget::ConfiguredPath(path) = &effect.target else {
            continue;
        };
        let slots = path
            .sources
            .iter()
            .map(|source| &source.slot)
            .chain(&path.fallback_parent_slots)
            .chain(path.relative_to.iter().map(|anchor| &anchor.slot))
            .chain(
                path.relative_to
                    .iter()
                    .filter_map(|anchor| anchor.fallback_parent_slot.as_ref()),
            );
        for slot in slots {
            if !names.contains(slot.as_str()) {
                return Err(NormalizeError::InvalidConfiguredPath(format!(
                    "undeclared configured path slot: {}",
                    slot.as_str()
                )));
            }
        }
    }
    Ok(())
}

fn validate_subcommand_configured_paths(
    nodes: &[SubcommandNode],
    inherited: &BTreeSet<String>,
    inherited_modifiers: &BTreeSet<String>,
) -> Result<(), NormalizeError> {
    for node in nodes {
        validate_configured_path_references(
            &node.forms,
            &node.modifiers,
            inherited,
            inherited_modifiers,
        )?;
        let names = declared_parameter_names(&node.forms, &node.modifiers, inherited);
        let mut modifier_names = inherited_modifiers.clone();
        modifier_names.extend(
            node.modifiers
                .iter()
                .map(|modifier| modifier.id.as_str().to_string()),
        );
        validate_subcommand_configured_paths(&node.children, &names, &modifier_names)?;
    }
    Ok(())
}

fn validate_option_prefixes(
    policy: OptionPrefixPolicy,
    modifiers: &[Modifier],
    forms: &[Form],
) -> Result<(), NormalizeError> {
    if policy == OptionPrefixPolicy::DashAndPlus {
        return Ok(());
    }
    let modifier_names = modifiers.iter().flat_map(|m| m.matcher.flag_names());
    let parameter_names = forms
        .iter()
        .flat_map(|f| &f.parameters)
        .chain(modifiers.iter().flat_map(|m| &m.parameters))
        .filter_map(|p| {
            if let BindingSpec::FollowingFlag { flag_name, .. } = &p.binding {
                Some(flag_name)
            } else {
                None
            }
        });
    if modifier_names
        .chain(parameter_names)
        .any(|n| n.as_str().starts_with('+'))
    {
        return Err(NormalizeError::InvalidOptionScope(
            "plus-prefixed options require option_prefixes: dash_and_plus".into(),
        ));
    }
    Ok(())
}

fn validate_subcommand_option_prefixes(
    policy: OptionPrefixPolicy,
    nodes: &[SubcommandNode],
) -> Result<(), NormalizeError> {
    for node in nodes {
        validate_option_prefixes(policy, &node.modifiers, &node.forms)?;
        validate_subcommand_option_prefixes(policy, &node.children)?;
    }
    Ok(())
}

fn normalize_option_scope(raw: RawOptionScopePolicy) -> OptionScopePolicy {
    match raw {
        RawOptionScopePolicy::AllArguments => OptionScopePolicy::AllArguments,
        RawOptionScopePolicy::LeadingOptions => OptionScopePolicy::LeadingOptions,
        RawOptionScopePolicy::LeadingOptionsWithOperand => {
            OptionScopePolicy::LeadingOptionsWithOperand
        }
        RawOptionScopePolicy::PermutedOptions => OptionScopePolicy::PermutedOptions,
    }
}

fn validate_option_scope(
    policy: OptionScopePolicy,
    matching: OptionMatchingPolicy,
    modifiers: &[Modifier],
    forms: &[Form],
    exact_option_words: &[FlagName],
) -> Result<(), NormalizeError> {
    for modifier in modifiers {
        if let Some(condition) = &modifier.effects_when {
            if condition.last_parameter_not_matching.is_some()
                && condition.last_option_not_matching.is_some()
            {
                return Err(NormalizeError::InvalidOptionScope(
                    "effects_when accepts one final-occurrence comparison".into(),
                ));
            }
            if let Some((slot, _)) = &condition.last_parameter_not_matching {
                if policy == OptionScopePolicy::AllArguments
                    || !modifier.parameters.iter().any(|p| {
                        p.name == *slot
                            && p.semantic == SemanticType::PlainValue
                            && matches!(p.binding, BindingSpec::FollowingMatchedFlag { .. })
                    })
                {
                    return Err(NormalizeError::InvalidOptionScope(
                        "effects_when.last_parameter_not_matching requires an owned plain-value modifier operand".into(),
                    ));
                }
            }
            if condition.last_option_not_matching.is_some()
                && (policy == OptionScopePolicy::AllArguments
                    || !matches!(modifier.matcher, ModifierMatcher::AnyFlag(_)))
            {
                return Err(NormalizeError::InvalidOptionScope(
                    "effects_when.last_option_not_matching requires scoped any_flag ownership"
                        .into(),
                ));
            }
            if condition
                .unless_modifiers
                .iter()
                .any(|id| !modifiers.iter().any(|m| m.id == *id))
            {
                return Err(NormalizeError::InvalidOptionScope(
                    "effects_when.unless_modifiers references an undeclared modifier".into(),
                ));
            }
            if condition
                .unless_forms
                .iter()
                .any(|id| !forms.iter().any(|f| f.id == *id))
            {
                return Err(NormalizeError::InvalidOptionScope(
                    "effects_when.unless_forms references an undeclared form".into(),
                ));
            }
        }
    }
    if policy == OptionScopePolicy::AllArguments && !exact_option_words.is_empty() {
        return Err(NormalizeError::InvalidOptionScope(
            "exact_option_words requires scoped option ownership".into(),
        ));
    }
    if policy == OptionScopePolicy::AllArguments
        && matching == OptionMatchingPolicy::DeclaredShortWords
    {
        return Err(NormalizeError::InvalidOptionScope(
            "declared_short_words requires scoped option ownership".into(),
        ));
    }
    if policy == OptionScopePolicy::AllArguments
        && modifiers
            .iter()
            .flat_map(|m| &m.parameters)
            .chain(forms.iter().flat_map(|f| &f.parameters))
            .any(|p| matches!(p.binding, BindingSpec::PositionalGroups { .. }))
    {
        return Err(NormalizeError::InvalidOptionScope(
            "positional_groups requires scoped option ownership".into(),
        ));
    }
    if policy == OptionScopePolicy::AllArguments && modifiers.iter().any(|m| m.ends_option_scope) {
        return Err(NormalizeError::InvalidOptionScope(
            "ends_option_scope requires scoped option parsing".into(),
        ));
    }
    if policy == OptionScopePolicy::AllArguments
        && modifiers
            .iter()
            .flat_map(|m| &m.parameters)
            .chain(forms.iter().flat_map(|f| &f.parameters))
            .any(|p| {
                matches!(
                    p.binding,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::OptionalShortOctalPrefix
                            | FlagOperandMode::WordAttached
                            | FlagOperandMode::OptionalWordAttached
                            | FlagOperandMode::WordAttachedOrNextArg
                    } | BindingSpec::FollowingFlag {
                        operand_mode: FlagOperandMode::OptionalShortOctalPrefix
                            | FlagOperandMode::WordAttached
                            | FlagOperandMode::OptionalWordAttached
                            | FlagOperandMode::WordAttachedOrNextArg,
                        ..
                    }
                )
            })
    {
        return Err(NormalizeError::InvalidOptionScope(
            "native attached operand grammars require scoped option ownership".into(),
        ));
    }
    if policy != OptionScopePolicy::AllArguments {
        crate::option_scope::validate_declarations(modifiers, forms, matching, exact_option_words)
            .map_err(NormalizeError::InvalidOptionScope)?;
    }
    Ok(())
}

fn normalize_option_matching(raw: RawOptionMatchingPolicy) -> OptionMatchingPolicy {
    match raw {
        RawOptionMatchingPolicy::ShortClusters => OptionMatchingPolicy::ShortClusters,
        RawOptionMatchingPolicy::ExactNames => OptionMatchingPolicy::ExactNames,
        RawOptionMatchingPolicy::DeclaredShortWords => OptionMatchingPolicy::DeclaredShortWords,
    }
}

fn normalize_identity(raw: RawCommandIdentity) -> Result<CommandIdentity, NormalizeError> {
    ensure_non_empty(&raw.canonical_name, "identity.canonical_name")?;

    let mut seen = BTreeSet::new();
    seen.insert(raw.canonical_name.clone());

    let mut aliases = Vec::with_capacity(raw.aliases.len());
    for alias in raw.aliases {
        ensure_non_empty(&alias, "identity.aliases")?;
        if !seen.insert(alias.clone()) {
            return Err(NormalizeError::DuplicateAlias(alias));
        }
        aliases.push(CommandName::new(alias));
    }

    let mut module_entrypoints = Vec::new();
    let mut entries = BTreeSet::new();
    for entry in raw.module_entrypoints {
        ensure_non_empty(&entry.runtime, "identity.module_entrypoints.runtime")?;
        ensure_non_empty(&entry.name, "identity.module_entrypoints.name")?;
        if !entries.insert((entry.runtime.clone(), entry.name.clone())) {
            return Err(NormalizeError::DuplicateAlias(format!(
                "{}:{}",
                entry.runtime, entry.name
            )));
        }
        module_entrypoints.push(crate::types::ModuleEntrypoint {
            runtime: entry.runtime,
            name: entry.name,
        });
    }
    if raw.module_only && (module_entrypoints.is_empty() || !aliases.is_empty()) {
        return Err(NormalizeError::InvalidProfileKind(
            "module_only requires module entries and no executable aliases".into(),
        ));
    }
    Ok(CommandIdentity {
        canonical_name: CommandName::new(raw.canonical_name),
        execution_domain: raw.execution_domain,
        aliases,
        module_only: raw.module_only,
        module_entrypoints,
    })
}

fn normalize_trust(raw: RawProfileTrustMetadata) -> ProfileTrustMetadata {
    ProfileTrustMetadata {
        tier: match raw.tier {
            RawProfileTrustTier::TierA => ProfileTrustTier::TierA,
            RawProfileTrustTier::TierB => ProfileTrustTier::TierB,
            RawProfileTrustTier::TierC => ProfileTrustTier::TierC,
        },
        source: match raw.source {
            RawProfileSourceKind::BuiltIn => ProfileSourceKind::BuiltIn,
            RawProfileSourceKind::User => ProfileSourceKind::User,
            RawProfileSourceKind::ImportedLegacy => ProfileSourceKind::ImportedLegacy,
            RawProfileSourceKind::Generated => ProfileSourceKind::Generated,
        },
        reviewed_by: raw.reviewed_by,
        review_notes: raw.review_notes,
    }
}

fn normalize_platform(raw: RawPlatformConstraints) -> PlatformConstraints {
    PlatformConstraints {
        os_families: raw
            .os_families
            .into_iter()
            .map(|value| match value {
                RawOsFamily::Posix => OsFamily::Posix,
                RawOsFamily::Linux => OsFamily::Linux,
                RawOsFamily::Macos => OsFamily::MacOs,
                RawOsFamily::Windows => OsFamily::Windows,
            })
            .collect(),
        shell_families: raw
            .shell_families
            .into_iter()
            .map(|value| match value {
                RawShellFamily::Bourne => ShellFamily::Bourne,
                RawShellFamily::Bash => ShellFamily::Bash,
                RawShellFamily::Sh => ShellFamily::Sh,
                RawShellFamily::Dash => ShellFamily::Dash,
                RawShellFamily::Powershell => ShellFamily::PowerShell,
                RawShellFamily::Cmd => ShellFamily::Cmd,
            })
            .collect(),
        requires_features: raw
            .requires_features
            .into_iter()
            .map(|value| match value {
                RawRuntimeFeature::InteractiveSession => RuntimeFeature::InteractiveSession,
                RawRuntimeFeature::StdinPayloadAvailable => RuntimeFeature::StdinPayloadAvailable,
                RawRuntimeFeature::PipelineInputAvailable => RuntimeFeature::PipelineInputAvailable,
            })
            .collect(),
    }
}

fn normalize_forms(raw_forms: Vec<RawForm>) -> Result<Vec<Form>, NormalizeError> {
    ensure_unique_form_ids(&raw_forms)?;
    raw_forms.into_iter().map(normalize_form).collect()
}

fn normalize_form(raw: RawForm) -> Result<Form, NormalizeError> {
    ensure_non_empty(&raw.id, "forms.id")?;
    ensure_unique_parameter_names(&raw.parameters)?;
    if raw
        .extensions
        .get("caushell.form/suppress_modifier_effects")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(NormalizeError::InvalidExtensionKey(
            "caushell.form/suppress_modifier_effects must be boolean".into(),
        ));
    }

    Ok(Form {
        id: FormId::new(raw.id),
        operation_semantics_unresolved: raw.operation_semantics_unresolved,
        selector: normalize_selector_expr(raw.selector)?,
        remaining_selector: normalize_selector_expr(raw.remaining_selector)?,
        parameters: raw
            .parameters
            .into_iter()
            .map(normalize_parameter)
            .collect::<Result<Vec<_>, _>>()?,
        payload_projections: raw
            .payload_projections
            .into_iter()
            .map(normalize_payload_projection)
            .collect::<Result<Vec<_>, _>>()?,
        implicit_inputs: raw
            .implicit_inputs
            .into_iter()
            .map(normalize_implicit_input)
            .collect::<Result<Vec<_>, _>>()?,
        effects: raw
            .effects
            .into_iter()
            .map(normalize_effect)
            .collect::<Result<Vec<_>, _>>()?,
        stream_contract: raw.stream_contract.map(normalize_stream_contract),
        stdout_growth: raw.stdout_growth,
        stdout_records: raw
            .stdout_records
            .map(normalize_stdout_records)
            .transpose()?,
        stdout_scalar: raw.stdout_scalar,
        stdout_scalar_native_variant: raw.stdout_scalar_native_variant,
        stdout_scalar_argv_grammar: raw.stdout_scalar_argv_grammar,
        stdout_scalar_inputs: raw
            .stdout_scalar_inputs
            .into_iter()
            .map(SlotName::new)
            .collect(),
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn validate_stdout_scalars(forms: &[Form]) -> Result<(), NormalizeError> {
    for form in forms {
        if let Some(variant) = &form.stdout_scalar_native_variant {
            if form.stdout_scalar.is_none()
                || variant.is_empty()
                || variant.len() > 128
                || !variant
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(NormalizeError::InvalidStdoutScalar(
                    "native variant requires a scalar contract and a bounded identifier".into(),
                ));
            }
        }
        if form.stdout_scalar == Some(crate::StdoutScalarShape::AbsolutePath)
            && !form
                .stream_contract
                .is_some_and(|s| s.stdout_mode == StreamOutputMode::PathList)
        {
            return Err(NormalizeError::InvalidStdoutScalar(
                "absolute_path requires a path_list stdout contract".into(),
            ));
        }
        if form.stdout_scalar == Some(crate::StdoutScalarShape::ArithmeticText)
            && !form
                .stream_contract
                .is_some_and(|s| s.stdout_mode == StreamOutputMode::Data)
        {
            return Err(NormalizeError::InvalidStdoutScalar(
                "arithmetic_text requires a data stdout contract".into(),
            ));
        }
        if form.stdout_scalar_argv_grammar.is_some()
            && form.stdout_scalar != Some(crate::StdoutScalarShape::ArithmeticText)
        {
            return Err(NormalizeError::InvalidStdoutScalar(
                "stdout_scalar_argv_grammar requires an arithmetic_text stdout contract".into(),
            ));
        }
        if form
            .stdout_scalar_inputs
            .iter()
            .any(|slot| !form.parameters.iter().any(|p| p.name == *slot))
        {
            return Err(NormalizeError::InvalidStdoutScalar(
                "stdout_scalar_inputs must name declared form parameters".into(),
            ));
        }
    }
    Ok(())
}

fn normalize_stdout_records(
    raw: crate::RawStdoutRecordContract,
) -> Result<crate::StdoutRecordContract, NormalizeError> {
    let projection = match raw.projection {
        crate::RawStdoutRecordProjection::Paths {
            roots_slot,
            default_root,
            separator,
            escape_modifiers,
        } => {
            ensure_non_empty(&roots_slot, "stdout_records.roots_slot")?;
            if default_root
                .as_ref()
                .is_some_and(|r| r.is_empty() || r.contains('\0'))
            {
                return Err(NormalizeError::InvalidStdoutRecords(
                    "invalid default root".into(),
                ));
            }
            crate::StdoutRecordProjection::Paths {
                roots_slot: SlotName::new(roots_slot),
                default_root,
                separator: match separator {
                    crate::RawStreamRecordSeparator::Nul => crate::StreamRecordSeparator::Nul,
                },
                escape_modifiers: escape_modifiers.into_iter().map(ModifierId::new).collect(),
            }
        }
        crate::RawStdoutRecordProjection::FormattedPaths {
            roots_slot,
            default_root,
            formats_slot,
            syntax,
            escape_modifiers,
            max_depth_slot,
        } => {
            ensure_non_empty(&roots_slot, "stdout_records.roots_slot")?;
            ensure_non_empty(&formats_slot, "stdout_records.formats_slot")?;
            if default_root
                .as_ref()
                .is_some_and(|r| r.is_empty() || r.contains('\0'))
            {
                return Err(NormalizeError::InvalidStdoutRecords(
                    "invalid default root".into(),
                ));
            }
            crate::StdoutRecordProjection::FormattedPaths {
                roots_slot: SlotName::new(roots_slot),
                default_root,
                formats_slot: SlotName::new(formats_slot),
                syntax,
                escape_modifiers: escape_modifiers.into_iter().map(ModifierId::new).collect(),
                max_depth_slot: max_depth_slot.map(SlotName::new),
            }
        }
        crate::RawStdoutRecordProjection::Stdin => crate::StdoutRecordProjection::Stdin,
        crate::RawStdoutRecordProjection::StdinTransform { transform } =>
            crate::StdoutRecordProjection::StdinTransform { transform },
    };
    Ok(crate::StdoutRecordContract {
        native: raw.native,
        projection,
        empty_slots: raw.empty_slots.into_iter().map(SlotName::new).collect(),
        required_modifiers: raw
            .required_modifiers
            .into_iter()
            .map(ModifierId::new)
            .collect(),
        excluded_modifiers: raw
            .excluded_modifiers
            .into_iter()
            .map(ModifierId::new)
            .collect(),
    })
}

fn validate_stdout_records(forms: &[Form], modifiers: &[Modifier]) -> Result<(), NormalizeError> {
    validate_stream_growth(forms, modifiers)?;
    for form in forms {
        let Some(records) = &form.stdout_records else {
            continue;
        };
        let Some(stream) = form.stream_contract else {
            return Err(NormalizeError::InvalidStdoutRecords(
                "requires stream_contract".into(),
            ));
        };
        if records
            .empty_slots
            .iter()
            .any(|slot| !form.parameters.iter().any(|p| p.name == *slot))
        {
            return Err(NormalizeError::InvalidStdoutRecords(
                "empty_slots requires declared form parameters".into(),
            ));
        }
        let mut ids = records
            .required_modifiers
            .iter()
            .chain(&records.excluded_modifiers)
            .collect::<Vec<_>>();
        match &records.projection {
            crate::StdoutRecordProjection::Paths {
                roots_slot,
                escape_modifiers,
                ..
            } => {
                if stream.stdout_mode != StreamOutputMode::PathList
                    || !form.parameters.iter().any(|p| {
                        p.name == *roots_slot && matches!(p.semantic, SemanticType::Path(_))
                    })
                {
                    return Err(NormalizeError::InvalidStdoutRecords(
                        "paths requires path_list stdout and a declared path slot".into(),
                    ));
                }
                ids.extend(escape_modifiers);
            }
            crate::StdoutRecordProjection::Stdin | crate::StdoutRecordProjection::StdinTransform { .. } => {
                if stream.stdin_mode == StreamInputMode::Ignored
                    || stream.stdout_mode == StreamOutputMode::Opaque
                {
                    return Err(NormalizeError::InvalidStdoutRecords(
                        "stdin forwarding requires data input/output".into(),
                    ));
                }
            }
            crate::StdoutRecordProjection::FormattedPaths {
                roots_slot,
                formats_slot,
                escape_modifiers,
                max_depth_slot,
                ..
            } => {
                if stream.stdout_mode == StreamOutputMode::Opaque
                    || !form.parameters.iter().any(|p| {
                        p.name == *roots_slot && matches!(p.semantic, SemanticType::Path(_))
                    })
                    || !form
                        .parameters
                        .iter()
                        .chain(modifiers.iter().flat_map(|m| &m.parameters))
                        .any(|p| {
                            p.name == *formats_slot
                                && matches!(&p.semantic, SemanticType::StructuredValue(s)
                                    if s.context == crate::StructuredValueContext::FormatString)
                        })
                    || max_depth_slot.as_ref().is_some_and(|slot| {
                        !modifiers.iter().flat_map(|m| &m.parameters).any(|p| {
                            p.name == *slot && matches!(p.semantic, SemanticType::PlainValue)
                        })
                    })
                {
                    return Err(NormalizeError::InvalidStdoutRecords(
                        "formatted_paths requires nonopaque stdout, a path slot and a format_string slot".into(),
                    ));
                }
                ids.extend(escape_modifiers);
            }
        }
        if ids.iter().any(|id| !modifiers.iter().any(|m| m.id == **id))
            || records
                .required_modifiers
                .iter()
                .any(|id| records.excluded_modifiers.contains(id))
        {
            return Err(NormalizeError::InvalidStdoutRecords(
                "unknown or contradictory modifier".into(),
            ));
        }
    }
    Ok(())
}

fn validate_stream_growth(forms: &[Form], modifiers: &[Modifier]) -> Result<(), NormalizeError> {
    use crate::StreamGrowthContract;
    for form in forms {
        let Some(contract) = &form.stdout_growth else {
            continue;
        };
        if form.stream_contract.is_none() {
            return Err(NormalizeError::InvalidStreamGrowth(
                "stdout_growth requires stream_contract".into(),
            ));
        }
        let mut slots = Vec::new();
        let mut ids = Vec::new();
        let mut count_slots = Vec::new();
        match contract {
            StreamGrowthContract::Continuous {
                required_modifier,
                finite_count_slots,
                ..
            } => {
                ids.extend(required_modifier.iter());
                slots.extend(finite_count_slots.iter());
                count_slots.extend(finite_count_slots.iter());
            }
            StreamGrowthContract::PreserveRecords { empty_slots } => slots.extend(empty_slots),
            StreamGrowthContract::Prefix {
                counters,
                nul_modifier,
                record_bound_empty_slots,
                ..
            } => {
                ids.extend(nul_modifier.iter());
                slots.extend(counters.iter().map(|counter| &counter.slot));
                count_slots.extend(counters.iter().map(|counter| &counter.slot));
                slots.extend(record_bound_empty_slots);
                let mut unique = BTreeSet::new();
                if counters.is_empty() || counters.iter().any(|c| !unique.insert(&c.slot)) {
                    return Err(NormalizeError::InvalidStreamGrowth(
                        "prefix counters must be nonempty and unique".into(),
                    ));
                }
            }
            StreamGrowthContract::Finite => {}
        }
        if ids
            .into_iter()
            .any(|id| id.is_empty() || !modifiers.iter().any(|m| m.id.as_str() == id))
        {
            return Err(NormalizeError::InvalidStreamGrowth(
                "growth references an undeclared modifier".into(),
            ));
        }
        // Structured projections can publish named virtual semantic slots.
        let declared = |slot: &String| {
            form.parameters
                .iter()
                .chain(modifiers.iter().flat_map(|m| &m.parameters))
                .any(|p| {
                    p.name.as_str() == slot
                        || p.structured_projection.as_ref().is_some_and(|s| {
                            s.branches
                                .iter()
                                .filter_map(|b| b.target.as_ref())
                                .chain(s.fallback.iter())
                                .any(|t| t.name.as_str() == slot)
                        })
                })
        };
        if slots
            .into_iter()
            .any(|slot| slot.is_empty() || !declared(slot))
        {
            return Err(NormalizeError::InvalidStreamGrowth(
                "growth references an undeclared slot".into(),
            ));
        }
        if count_slots.into_iter().any(|slot| {
            !modifiers.iter().flat_map(|m| &m.parameters).any(|p| {
                p.name.as_str() == slot
                    && p.semantic == SemanticType::PlainValue
                    && matches!(p.binding, BindingSpec::FollowingMatchedFlag { .. })
                    && matches!(
                        p.cardinality,
                        Cardinality::RequiredOne | Cardinality::RequiredMany
                    )
            })
        }) {
            return Err(NormalizeError::InvalidStreamGrowth(
                "growth counters require owned, required plain-value modifier operands".into(),
            ));
        }
    }
    Ok(())
}

fn normalize_selector_expr(raw: RawSelectorExpr) -> Result<SelectorExpr, NormalizeError> {
    match raw {
        RawSelectorExpr::All { items } => Ok(SelectorExpr::All(
            items
                .into_iter()
                .map(normalize_selector_expr)
                .collect::<Result<Vec<_>, _>>()?,
        )),
        RawSelectorExpr::Any { items } => Ok(SelectorExpr::Any(
            items
                .into_iter()
                .map(normalize_selector_expr)
                .collect::<Result<Vec<_>, _>>()?,
        )),
        RawSelectorExpr::Not { item } => {
            Ok(SelectorExpr::Not(Box::new(normalize_selector_expr(*item)?)))
        }
        RawSelectorExpr::HasFlag { flag } => {
            ensure_non_empty(&flag, "selector.flag")?;
            Ok(SelectorExpr::Predicate(SelectorPredicate::HasFlag(
                FlagName::new(flag),
            )))
        }
        RawSelectorExpr::HasFlagAtLeast { flag, count } => {
            ensure_non_empty(&flag, "selector.flag")?;
            Ok(SelectorExpr::Predicate(SelectorPredicate::HasFlagAtLeast(
                FlagName::new(flag),
                count,
            )))
        }
        RawSelectorExpr::LacksFlag { flag } => {
            ensure_non_empty(&flag, "selector.flag")?;
            Ok(SelectorExpr::Predicate(SelectorPredicate::LacksFlag(
                FlagName::new(flag),
            )))
        }
        RawSelectorExpr::HasModifier { modifier } => {
            ensure_non_empty(&modifier, "selector.modifier")?;
            Ok(SelectorExpr::Predicate(SelectorPredicate::HasModifier(
                ModifierId::new(modifier),
            )))
        }
        RawSelectorExpr::HasModifierParameterMatching {
            modifier,
            parameter,
            matcher,
            last,
        } => {
            ensure_non_empty(&modifier, "selector.modifier")?;
            ensure_non_empty(&parameter, "selector.parameter")?;
            Ok(SelectorExpr::Predicate(
                SelectorPredicate::HasModifierParameterMatching(
                    ModifierId::new(modifier),
                    SlotName::new(parameter),
                    normalize_value_matcher(matcher)?,
                    last,
                ),
            ))
        }
        RawSelectorExpr::HasSyntaxToken { node_kind, value } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasSyntaxToken(node_kind, value),
        )),
        RawSelectorExpr::HasArgumentAtMatching { index, matcher } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasArgumentAtMatching(index, normalize_value_matcher(matcher)?),
        )),
        RawSelectorExpr::HasPositionalAt { index } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasPositionalAt(index),
        )),
        RawSelectorExpr::ExactArgumentCount { count } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::ExactArgumentCount(count),
        )),
        RawSelectorExpr::ExactPositionalCount { count } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::ExactPositionalCount(count),
        )),
        RawSelectorExpr::HasPositionalBeforeDashDashAt { index } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasPositionalBeforeDashDashAt(index),
        )),
        RawSelectorExpr::HasPositionalAtMatching { index, matcher } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasPositionalAtMatching(index, normalize_value_matcher(matcher)?),
        )),
        RawSelectorExpr::HasPositionalAtOrAfterMatching { index, matcher } => Ok(
            SelectorExpr::Predicate(SelectorPredicate::HasPositionalAtOrAfterMatching(
                index,
                normalize_value_matcher(matcher)?,
            )),
        ),
        RawSelectorExpr::HasPositionalAfterLeadingMatcher { matcher } => Ok(
            SelectorExpr::Predicate(SelectorPredicate::HasPositionalAfterLeadingMatcher(
                normalize_value_matcher(matcher)?,
            )),
        ),
        RawSelectorExpr::NoPositionalAfterLeadingMatcher { matcher } => Ok(
            SelectorExpr::Predicate(SelectorPredicate::NoPositionalAfterLeadingMatcher(
                normalize_value_matcher(matcher)?,
            )),
        ),
        RawSelectorExpr::LastPositionalMatches { matcher } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::LastPositionalMatches(normalize_value_matcher(matcher)?),
        )),
        RawSelectorExpr::OptionsBeforePositionals => Ok(SelectorExpr::Predicate(
            SelectorPredicate::OptionsBeforePositionals,
        )),
        RawSelectorExpr::ContiguousPositionals => Ok(SelectorExpr::Predicate(
            SelectorPredicate::ContiguousPositionals,
        )),
        RawSelectorExpr::NoPositionalArgs => {
            Ok(SelectorExpr::Predicate(SelectorPredicate::NoPositionalArgs))
        }
        RawSelectorExpr::NoArguments => Ok(SelectorExpr::Predicate(SelectorPredicate::NoArguments)),
        RawSelectorExpr::HasDashDash => Ok(SelectorExpr::Predicate(SelectorPredicate::HasDashDash)),
        RawSelectorExpr::NoDashDash => Ok(SelectorExpr::Predicate(SelectorPredicate::NoDashDash)),
        RawSelectorExpr::StdinPayloadAvailable => Ok(SelectorExpr::Predicate(
            SelectorPredicate::StdinPayloadAvailable,
        )),
        RawSelectorExpr::InteractiveSession => Ok(SelectorExpr::Predicate(
            SelectorPredicate::InteractiveSession,
        )),
        RawSelectorExpr::HasSubcommandPath { path } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasSubcommandPath(path),
        )),
        RawSelectorExpr::HasRuntimeFeature { feature } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasRuntimeFeature(normalize_runtime_feature(feature)),
        )),
        RawSelectorExpr::HasOrdinaryNativeLookup => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasOrdinaryNativeLookup,
        )),
        RawSelectorExpr::HasNativeVariant { variant } => Ok(SelectorExpr::Predicate(
            SelectorPredicate::HasNativeVariant(variant),
        )),
    }
}

fn normalize_stream_contract(raw: RawStreamContract) -> StreamContract {
    StreamContract {
        stdin_mode: match raw.stdin_mode {
            RawStreamInputMode::Ignored => StreamInputMode::Ignored,
            RawStreamInputMode::DeclaredEffects => StreamInputMode::DeclaredEffects,
            RawStreamInputMode::DataOptional => StreamInputMode::DataOptional,
            RawStreamInputMode::DataRequired => StreamInputMode::DataRequired,
            RawStreamInputMode::PayloadOptional => StreamInputMode::PayloadOptional,
            RawStreamInputMode::PayloadRequired => StreamInputMode::PayloadRequired,
        },
        stdout_mode: normalize_stream_output_mode(raw.stdout_mode),
        stderr_mode: normalize_stream_output_mode(raw.stderr_mode),
        stdout_dependency: raw.stdout_dependency,
        stderr_dependency: raw.stderr_dependency,
        stdout_from_payload: raw.stdout_from_payload,
    }
}

fn normalize_stream_output_mode(raw: RawStreamOutputMode) -> StreamOutputMode {
    match raw {
        RawStreamOutputMode::Opaque => StreamOutputMode::Opaque,
        RawStreamOutputMode::Data => StreamOutputMode::Data,
        RawStreamOutputMode::CommandText => StreamOutputMode::CommandText,
        RawStreamOutputMode::PathList => StreamOutputMode::PathList,
    }
}

fn normalize_modifiers(raw_modifiers: Vec<RawModifier>) -> Result<Vec<Modifier>, NormalizeError> {
    ensure_unique_modifier_ids(&raw_modifiers)?;
    raw_modifiers.into_iter().map(normalize_modifier).collect()
}

fn normalize_modifier(raw: RawModifier) -> Result<Modifier, NormalizeError> {
    ensure_non_empty(&raw.id, "modifiers.id")?;
    ensure_unique_parameter_names(&raw.parameters)?;

    Ok(Modifier {
        id: ModifierId::new(raw.id),
        matcher: normalize_modifier_matcher(raw.matcher)?,
        effects_when: raw
            .effects_when
            .map(|condition| {
                let unless_modifiers = condition
                    .unless_modifiers
                    .into_iter()
                    .map(|id| {
                        ensure_non_empty(&id, "modifiers.effects_when.unless_modifiers")?;
                        Ok(ModifierId::new(id))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?;
                let unless_forms = condition
                    .unless_forms
                    .into_iter()
                    .map(|id| {
                        ensure_non_empty(&id, "modifiers.effects_when.unless_forms")?;
                        Ok(FormId::new(id))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?;
                let last_option_not_matching = condition
                    .last_option_not_matching
                    .map(|raw| {
                        let matcher = normalize_value_matcher(raw)?;
                        let regex = match &matcher {
                            ValueMatcher::RegexPattern(pattern) => {
                                Some(crate::CompiledOperandRegex::compile(pattern).map_err(
                                    |e| NormalizeError::InvalidOptionScope(e.to_string()),
                                )?)
                            }
                            _ => None,
                        };
                        Ok(crate::OptionOperandMatcher { matcher, regex })
                    })
                    .transpose()?;
                Ok(crate::ModifierEffectCondition {
                    unless_modifiers,
                    unless_forms,
                    last_option_not_matching,
                    last_parameter_not_matching: condition
                        .last_parameter_not_matching
                        .map(|raw| {
                            ensure_non_empty(
                                &raw.parameter,
                                "effects_when.last_parameter_not_matching.parameter",
                            )?;
                            let matcher = normalize_value_matcher(raw.matcher)?;
                            let regex = match &matcher {
                                ValueMatcher::RegexPattern(pattern) => {
                                    Some(crate::CompiledOperandRegex::compile(pattern).map_err(
                                        |e| NormalizeError::InvalidOptionScope(e.to_string()),
                                    )?)
                                }
                                _ => None,
                            };
                            Ok((
                                crate::SlotName::new(raw.parameter),
                                crate::OptionOperandMatcher { matcher, regex },
                            ))
                        })
                        .transpose()?,
                })
            })
            .transpose()?,
        ends_option_scope: raw.ends_option_scope,
        parameters: raw
            .parameters
            .into_iter()
            .map(normalize_parameter)
            .collect::<Result<Vec<_>, _>>()?,
        effects: raw
            .effects
            .into_iter()
            .map(normalize_effect)
            .collect::<Result<Vec<_>, _>>()?,
        constraints: raw
            .constraints
            .into_iter()
            .map(normalize_modifier_constraint)
            .collect::<Result<Vec<_>, _>>()?,
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn normalize_modifier_matcher(raw: RawModifierMatcher) -> Result<ModifierMatcher, NormalizeError> {
    let normalize_flags = |flags: Vec<String>| -> Result<Vec<FlagName>, NormalizeError> {
        flags
            .into_iter()
            .map(|flag| {
                ensure_non_empty(&flag, "modifiers.matcher.flags")?;
                Ok(FlagName::new(flag))
            })
            .collect()
    };

    match raw {
        RawModifierMatcher::AnyFlag { flags } => {
            Ok(ModifierMatcher::AnyFlag(normalize_flags(flags)?))
        }
        RawModifierMatcher::AllFlags { flags } => {
            Ok(ModifierMatcher::AllFlags(normalize_flags(flags)?))
        }
    }
}

fn normalize_modifier_constraint(
    raw: RawModifierConstraint,
) -> Result<ModifierConstraint, NormalizeError> {
    match raw {
        RawModifierConstraint::MutuallyExclusiveWith { modifier } => {
            ensure_non_empty(&modifier, "modifiers.constraints.modifier")?;
            Ok(ModifierConstraint::MutuallyExclusiveWith(ModifierId::new(
                modifier,
            )))
        }
        RawModifierConstraint::RequiresModifier { modifier } => {
            ensure_non_empty(&modifier, "modifiers.constraints.modifier")?;
            Ok(ModifierConstraint::RequiresModifier(ModifierId::new(
                modifier,
            )))
        }
        RawModifierConstraint::RequiresFlag { flag } => {
            ensure_non_empty(&flag, "modifiers.constraints.flag")?;
            Ok(ModifierConstraint::RequiresFlag(FlagName::new(flag)))
        }
    }
}

fn normalize_parameter(raw: RawParameter) -> Result<Parameter, NormalizeError> {
    ensure_non_empty(&raw.name, "parameters.name")?;

    let semantic = normalize_semantic(raw.semantic)?;
    if matches!(raw.binding, RawBindingSpec::PositionalGroups { .. })
        && !matches!(
            raw.cardinality,
            Some(RawCardinality::RequiredMany | RawCardinality::OptionalMany)
        )
    {
        return Err(NormalizeError::InvalidPositionalGroup(
            "positional_groups requires a variadic cardinality".into(),
        ));
    }
    let value_projection = raw
        .value_projection
        .map(normalize_value_projection)
        .transpose()?;
    let structured_projection = raw
        .structured_projection
        .map(normalize_structured_projection)
        .transpose()?;
    let unknown_endpoint = value_projection == Some(crate::ValueProjection::Unknown)
        && matches!(semantic, SemanticType::Endpoint(_));
    if structured_projection.is_some()
        && ((value_projection.is_some() && !unknown_endpoint)
            || !matches!(
                semantic,
                SemanticType::PlainValue
                    | SemanticType::Path(crate::PathSemantic {
                        role: PathRole::Read | PathRole::Write | PathRole::Target,
                        ..
                    })
                    | SemanticType::Endpoint(_)
                    | SemanticType::Payload(crate::PayloadSemantic {
                        source: PayloadSource::ScriptFileRef,
                        ..
                    })
            ))
    {
        return Err(NormalizeError::InvalidStructuredProjection(
            "structured_projection requires an unprojected plain_value, filesystem path, endpoint or script_file_ref source"
                .into(),
        ));
    }
    if value_projection.is_some()
        && !matches!(&semantic,
            SemanticType::Path(path) if path.role != PathRole::CwdAnchor
        )
        && !(value_projection == Some(crate::ValueProjection::DescriptorPath)
            && semantic == SemanticType::PlainValue)
        && !unknown_endpoint
    {
        return Err(NormalizeError::InvalidValueProjection(format!(
            "parameter {}: value_projection requires a filesystem path (not cwd_anchor), descriptor plain value, or unknown endpoint semantic",
            raw.name
        )));
    }

    Ok(Parameter {
        name: SlotName::new(raw.name),
        semantic,
        value_projection,
        structured_projection,
        binding: normalize_binding(raw.binding)?,
        cardinality: raw
            .cardinality
            .map(normalize_cardinality)
            .unwrap_or(Cardinality::RequiredOne),
        value_constraints: raw
            .value_constraints
            .into_iter()
            .map(normalize_value_constraint)
            .collect::<Result<_, _>>()?,
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn normalize_structured_projection(
    raw: crate::RawStructuredProjection,
) -> Result<crate::StructuredProjection, NormalizeError> {
    use crate::{StructuredProjection, StructuredProjectionBranch, StructuredProjectionMatcher};
    if raw.last_value_only && raw.first_match_only {
        return Err(NormalizeError::InvalidStructuredProjection(
            "last_value_only and first_match_only are mutually exclusive".into(),
        ));
    }
    if let Some(separator) = &raw.separator {
        ensure_non_empty(separator, "structured_projection.separator")?;
    }
    if raw.native_syntax.is_some() && (raw.separator.is_some() || raw.first_match_only) {
        return Err(NormalizeError::InvalidStructuredProjection(
            "native operand syntax cannot be truncated by separator or first_match_only".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    let branches = raw
        .branches
        .into_iter()
        .map(|branch| {
            let matcher = match branch.matcher {
                crate::RawStructuredProjectionMatcher::RegexCapture { pattern, group } => {
                    ensure_non_empty(&pattern, "structured_projection.matcher.regex_capture")?;
                    let regex =
                        crate::CompiledOperandRegex::compile(&pattern).map_err(|error| {
                            NormalizeError::InvalidStructuredProjection(format!(
                                "invalid operand regex: {error}"
                            ))
                        })?;
                    if group >= regex.regex().captures_len() {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "capture group does not exist".into(),
                        ));
                    }
                    if !seen.insert(("regex_capture", format!("{group}:{pattern}"))) {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "duplicate regex branch".into(),
                        ));
                    }
                    StructuredProjectionMatcher::RegexCapture { regex, group }
                }
                crate::RawStructuredProjectionMatcher::Literal { value } => {
                    ensure_non_empty(&value, "structured_projection.matcher.literal")?;
                    if !seen.insert(("literal", value.clone())) {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "duplicate literal branch".into(),
                        ));
                    }
                    StructuredProjectionMatcher::Literal(value)
                }
                crate::RawStructuredProjectionMatcher::Prefix { value } => {
                    ensure_non_empty(&value, "structured_projection.matcher.prefix")?;
                    if !seen.insert(("prefix", value.clone())) {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "duplicate prefix branch".into(),
                        ));
                    }
                    StructuredProjectionMatcher::Prefix(value)
                }
                crate::RawStructuredProjectionMatcher::KeywordValue {
                    keyword,
                    case_insensitive,
                    allow_quoted_keyword,
                    disabled_values,
                    unresolved_markers,
                } => {
                    ensure_non_empty(&keyword, "structured_projection.matcher.keyword")?;
                    if keyword.chars().any(|c| c.is_whitespace() || c == '=') {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "keyword must not contain whitespace or '='".into(),
                        ));
                    }
                    for marker in &unresolved_markers {
                        ensure_non_empty(
                            marker,
                            "structured_projection.matcher.unresolved_marker",
                        )?;
                    }
                    for value in &disabled_values {
                        ensure_non_empty(value, "structured_projection.matcher.disabled_value")?;
                    }
                    let identity = if case_insensitive {
                        keyword.to_ascii_lowercase()
                    } else {
                        keyword.clone()
                    };
                    if !seen.insert((
                        if case_insensitive {
                            "keyword_insensitive"
                        } else {
                            "keyword_sensitive"
                        },
                        identity,
                    )) {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "duplicate keyword branch".into(),
                        ));
                    }
                    StructuredProjectionMatcher::KeywordValue {
                        keyword,
                        case_insensitive,
                        allow_quoted_keyword,
                        disabled_values,
                        unresolved_markers,
                    }
                }
            };
            Ok(StructuredProjectionBranch {
                matcher,
                requires_modifiers: branch
                    .requires_modifiers
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "structured_projection.requires_modifiers")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                unless_modifiers: branch
                    .unless_modifiers
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "structured_projection.unless_modifiers")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                unless_modifier: branch
                    .unless_modifier
                    .map(|name| {
                        ensure_non_empty(&name, "structured_projection.unless_modifier")?;
                        Ok(ModifierId::new(name))
                    })
                    .transpose()?,
                target: branch.target.map(normalize_structured_target).transpose()?,
                unless_parameter_matches: branch
                    .unless_parameter_matches
                    .map(|condition| {
                        ensure_non_empty(
                            &condition.name,
                            "structured_projection.unless_parameter_matches.name",
                        )?;
                        Ok(crate::types::ProjectionParameterCondition {
                            name: SlotName::new(condition.name),
                            matcher: normalize_value_matcher(condition.matcher)?,
                        })
                    })
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, NormalizeError>>()?;
    Ok(StructuredProjection {
        last_value_only: raw.last_value_only,
        native_syntax: raw.native_syntax.map(|syntax| match syntax {
            crate::raw::RawNativeOperandSyntax::PassphraseSource => {
                crate::types::NativeOperandSyntax::PassphraseSource
            }
            crate::raw::RawNativeOperandSyntax::CurlMultipart => {
                crate::types::NativeOperandSyntax::CurlMultipart
            }
            crate::raw::RawNativeOperandSyntax::CurlWriteOut => {
                crate::types::NativeOperandSyntax::CurlWriteOut
            }
        }),
        separator: raw.separator,
        first_match_only: raw.first_match_only,
        branches,
        fallback: raw.fallback.map(normalize_structured_target).transpose()?,
    })
}

fn normalize_structured_target(
    raw: crate::RawStructuredProjectionTarget,
) -> Result<crate::StructuredProjectionTarget, NormalizeError> {
    if raw.unresolved && !raw.sources.is_empty() {
        return Err(NormalizeError::InvalidStructuredProjection(
            "an unresolved target cannot also project a preferred source".into(),
        ));
    }
    ensure_non_empty(&raw.name, "structured_projection.target.name")?;
    let semantic = normalize_semantic(raw.semantic)?;
    if !matches!(
        &semantic,
        SemanticType::PlainValue
            | SemanticType::Path(_)
            | SemanticType::Endpoint(_)
            | SemanticType::CommandRef(_)
            | SemanticType::InProcessCodeLoad(_)
            | SemanticType::Payload(crate::PayloadSemantic {
                source: PayloadSource::DynamicReference,
                ..
            })
    ) {
        return Err(NormalizeError::InvalidStructuredProjection(
            "target must be plain_value, path, endpoint, command_ref, in_process_code_load or a dynamic payload reference".into(),
        ));
    }
    Ok(crate::StructuredProjectionTarget {
        name: SlotName::new(raw.name),
        semantic,
        unresolved: raw.unresolved,
        sources: normalize_slot_names(raw.sources, "structured_projection.target.sources")?,
    })
}

fn validate_structured_projection_references(
    forms: &[Form],
    modifiers: &[Modifier],
    inherited: &BTreeSet<String>,
    inherited_modifiers: &BTreeSet<String>,
) -> Result<(), NormalizeError> {
    let mut available_sources = inherited.clone();
    available_sources.extend(
        forms
            .iter()
            .flat_map(|f| &f.parameters)
            .chain(modifiers.iter().flat_map(|m| &m.parameters))
            .map(|p| p.name.as_str().to_string()),
    );
    // Validate each form together with its possible modifiers; alternative forms may reuse names.
    for form in forms
        .iter()
        .map(Some)
        .chain(forms.is_empty().then_some(None))
    {
        let parameters: Vec<_> = form
            .into_iter()
            .flat_map(|f| &f.parameters)
            .chain(modifiers.iter().flat_map(|m| &m.parameters))
            .collect();
        let mut source_names = inherited.clone();
        source_names.extend(parameters.iter().map(|p| p.name.as_str().to_string()));
        let mut targets: BTreeMap<&str, (usize, &SemanticType)> = BTreeMap::new();
        for (source_index, parameter) in parameters.iter().enumerate() {
            let Some(projection) = &parameter.structured_projection else {
                continue;
            };
            for branch in &projection.branches {
                if let Some(condition) = &branch.unless_parameter_matches {
                    // Only a raw control slot is eligible for a negative proof;
                    // projected targets can depend on this same grammar.
                    if !parameters.iter().any(|p| {
                        p.name == condition.name
                            && p.semantic == SemanticType::PlainValue
                            && p.value_projection.is_none()
                            && p.structured_projection.is_none()
                    }) {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "unless_parameter_matches must name an unprojected plain-value parameter".into(),
                        ));
                    }
                }
                if branch
                    .requires_modifiers
                    .iter()
                    .chain(branch.unless_modifiers.iter())
                    .any(|id| {
                        !inherited_modifiers.contains(id.as_str())
                            && !modifiers.iter().any(|m| m.id == *id)
                    })
                {
                    return Err(NormalizeError::InvalidStructuredProjection(
                        "projection modifier conditions must name declared modifiers".into(),
                    ));
                }
                let mut conditions = std::collections::BTreeSet::new();
                if branch
                    .requires_modifiers
                    .iter()
                    .chain(branch.unless_modifiers.iter())
                    .chain(branch.unless_modifier.iter())
                    .any(|id| !conditions.insert(id))
                {
                    return Err(NormalizeError::InvalidStructuredProjection(
                        "projection modifier conditions must be unique and noncontradictory".into(),
                    ));
                }
                if branch.unless_modifier.as_ref().is_some_and(|id| {
                    !inherited_modifiers.contains(id.as_str())
                        && !modifiers.iter().any(|m| m.id == *id)
                }) {
                    return Err(NormalizeError::InvalidStructuredProjection(
                        "unless_modifier must name a declared modifier".into(),
                    ));
                }
            }
            for target in projection
                .branches
                .iter()
                .filter_map(|b| b.target.as_ref())
                .chain(projection.fallback.iter())
            {
                if source_names.contains(target.name.as_str())
                    || targets
                        .get(target.name.as_str())
                        .is_some_and(|(owner, semantic)| {
                            *owner != source_index || *semantic != &target.semantic
                        })
                {
                    return Err(NormalizeError::InvalidStructuredProjection(format!(
                        "projected slot collision: {}",
                        target.name.as_str()
                    )));
                }
                // Mutually exclusive branches of ONE operand may name the
                // same semantic slot. Different operands or semantic types
                // still collide; branch-local unknowns never change its type.
                targets.insert(target.name.as_str(), (source_index, &target.semantic));
                for source in &target.sources {
                    if !available_sources.contains(source.as_str()) || source == &parameter.name {
                        return Err(NormalizeError::InvalidStructuredProjection(format!(
                            "invalid source slot: {}",
                            source.as_str()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn normalize_payload_projection(
    raw: crate::RawPayloadProjection,
) -> Result<crate::PayloadProjection, NormalizeError> {
    for name in [&raw.reads, &raw.writes, &raw.deletes] {
        ensure_non_empty(name, "payload_projections.target")?;
    }
    if raw.max_bytes == 0 || raw.max_operations == 0 {
        return Err(NormalizeError::InvalidPayloadProjection(
            "budgets must be positive".into(),
        ));
    }
    match (raw.format, &raw.executions) {
        (
            crate::RawPayloadFormat::SedProgram
            | crate::RawPayloadFormat::AwkProgram
            | crate::RawPayloadFormat::RenameArguments
            | crate::RawPayloadFormat::RenameUtilLinuxArguments
            | crate::RawPayloadFormat::RenamePerlArguments,
            Some(name),
        ) => {
            ensure_non_empty(name, "payload_projections.executions")?;
        }
        (
            crate::RawPayloadFormat::SedProgram
            | crate::RawPayloadFormat::AwkProgram
            | crate::RawPayloadFormat::RenameArguments
            | crate::RawPayloadFormat::RenameUtilLinuxArguments
            | crate::RawPayloadFormat::RenamePerlArguments,
            None,
        )
        | (crate::RawPayloadFormat::CodexApplyPatch, Some(_)) => {
            return Err(NormalizeError::InvalidPayloadProjection(
                "program and native argv formats require an executions slot; codex_apply_patch forbids it"
                    .into(),
            ));
        }
        _ => {}
    }
    let source = match raw.source {
        crate::RawPayloadInputSource::Slot { name } => {
            ensure_non_empty(&name, "payload_projections.source.name")?;
            crate::PayloadInputSource::Slot(SlotName::new(name))
        }
        crate::RawPayloadInputSource::Stdin => crate::PayloadInputSource::Stdin,
    };
    for slot in &raw.write_controls {
        ensure_non_empty(slot, "payload_projections.write_controls")?;
    }
    if let Some(slot) = &raw.stdout_emissions {
        ensure_non_empty(slot, "payload_projections.stdout_emissions")?;
        if !matches!(
            raw.format,
            crate::RawPayloadFormat::SedProgram | crate::RawPayloadFormat::AwkProgram
        ) {
            return Err(NormalizeError::InvalidPayloadProjection(
                "stdout_emissions requires a format with output semantics".into(),
            ));
        }
    }
    if let Some(name) = &raw.moves {
        ensure_non_empty(name, "payload_projections.moves")?;
        if !matches!(
            raw.format,
            crate::RawPayloadFormat::CodexApplyPatch
                | crate::RawPayloadFormat::RenameArguments
                | crate::RawPayloadFormat::RenameUtilLinuxArguments
                | crate::RawPayloadFormat::RenamePerlArguments
        ) {
            return Err(NormalizeError::InvalidPayloadProjection(
                "moves requires a format with native relocation semantics".into(),
            ));
        }
    }
    Ok(crate::PayloadProjection {
        format: match raw.format {
            crate::RawPayloadFormat::CodexApplyPatch => crate::PayloadFormat::CodexApplyPatch,
            crate::RawPayloadFormat::SedProgram => crate::PayloadFormat::SedProgram,
            crate::RawPayloadFormat::AwkProgram => crate::PayloadFormat::AwkProgram,
            crate::RawPayloadFormat::RenameArguments => crate::PayloadFormat::RenameArguments,
            crate::RawPayloadFormat::RenameUtilLinuxArguments => {
                crate::PayloadFormat::RenameUtilLinuxArguments
            }
            crate::RawPayloadFormat::RenamePerlArguments => {
                crate::PayloadFormat::RenamePerlArguments
            }
        },
        source,
        reads: SlotName::new(raw.reads),
        writes: SlotName::new(raw.writes),
        deletes: SlotName::new(raw.deletes),
        moves: raw.moves.map(SlotName::new),
        executions: raw.executions.map(SlotName::new),
        stdout_emissions: raw.stdout_emissions.map(SlotName::new),
        write_controls: raw.write_controls.into_iter().map(SlotName::new).collect(),
        max_bytes: raw.max_bytes,
        max_operations: raw.max_operations,
    })
}

fn validate_payload_projection_references(
    forms: &[Form],
    modifiers: &[Modifier],
    inherited: &BTreeSet<String>,
) -> Result<(), NormalizeError> {
    for form in forms {
        let parameters: Vec<_> = form
            .parameters
            .iter()
            .chain(modifiers.iter().flat_map(|m| &m.parameters))
            .collect();
        let mut names = inherited.clone();
        for parameter in &parameters {
            names.insert(parameter.name.as_str().to_string());
            if let Some(grammar) = &parameter.structured_projection {
                names.extend(
                    grammar
                        .branches
                        .iter()
                        .filter_map(|b| b.target.as_ref())
                        .chain(grammar.fallback.iter())
                        .map(|t| t.name.as_str().to_string()),
                );
            }
        }
        for projection in &form.payload_projections {
            if matches!(
                projection.format,
                crate::PayloadFormat::RenameArguments
                    | crate::PayloadFormat::RenameUtilLinuxArguments
                    | crate::PayloadFormat::RenamePerlArguments
            ) {
                let valid_argv = match &projection.source {
                    crate::PayloadInputSource::Slot(slot) => parameters.iter().any(|p| {
                        p.name == *slot
                            && p.binding == BindingSpec::RemainingArgs
                            && p.cardinality == Cardinality::OptionalMany
                    }),
                    _ => false,
                };
                if !valid_argv
                    || projection.moves.is_none()
                    || !projection.write_controls.is_empty()
                    || (projection.may_read_stdin()
                        && !form.implicit_inputs.iter().any(|i| {
                            i.source == ImplicitInputSource::StdinData
                                && i.semantic == SemanticType::PlainValue
                        }))
                {
                    return Err(NormalizeError::InvalidPayloadProjection(
                                "rename argv formats require an optional remaining_args slot, moves, no write_controls and a declared stdin_data source when stdin may be read".into()));
                }
            }
            let mut controls = BTreeSet::new();
            for slot in &projection.write_controls {
                if !controls.insert(slot.as_str())
                    || !parameters.iter().any(|p| {
                        p.name == *slot
                            && p.semantic == SemanticType::PlainValue
                            && p.value_projection.is_none()
                            && p.structured_projection.is_none()
                    })
                {
                    return Err(NormalizeError::InvalidPayloadProjection(format!(
                        "write control must reference a distinct unprojected plain-value slot: {}",
                        slot.as_str()
                    )));
                }
            }
            match &projection.source {
                crate::PayloadInputSource::Slot(slot) => {
                    if !parameters.iter().any(|p| {
                        p.name == *slot
                            && p.semantic == SemanticType::PlainValue
                            && p.value_projection.is_none()
                            && p.structured_projection.is_none()
                    }) {
                        return Err(NormalizeError::InvalidPayloadProjection(format!(
                            "source must be a declared unprojected plain-value slot in this form: {}",
                            slot.as_str()
                        )));
                    }
                }
                crate::PayloadInputSource::Stdin => {
                    if !form.implicit_inputs.iter().any(|i| {
                        i.source == ImplicitInputSource::StdinData
                            && i.semantic == SemanticType::PlainValue
                    }) {
                        return Err(NormalizeError::InvalidPayloadProjection(
                            "stdin source requires plain stdin_data declaration".into(),
                        ));
                    }
                }
            }
            for (slot, kind) in [
                (&projection.reads, EffectKind::ReadPath),
                (&projection.writes, EffectKind::WritePath),
                (&projection.deletes, EffectKind::DeletePath),
            ]
            .into_iter()
            .chain(
                projection
                    .moves
                    .iter()
                    .map(|slot| (slot, EffectKind::MovePath)),
            ) {
                if !names.insert(slot.as_str().to_string()) {
                    return Err(NormalizeError::InvalidPayloadProjection(format!(
                        "projected slot collision: {}",
                        slot.as_str()
                    )));
                }
                if !form
                    .effects
                    .iter()
                    .any(|e| e.kind == kind && e.target == EffectTarget::Slot(slot.clone()))
                {
                    return Err(NormalizeError::InvalidPayloadProjection(format!(
                        "missing {kind:?} effect for {}",
                        slot.as_str()
                    )));
                }
            }
            if let Some(slot) = &projection.executions {
                if !names.insert(slot.as_str().to_string())
                    || !form.effects.iter().any(|e| {
                        e.kind == EffectKind::ExecutePayload
                            && e.target == EffectTarget::Slot(slot.clone())
                    })
                {
                    return Err(NormalizeError::InvalidPayloadProjection(format!(
                        "execution slot collision or missing execute_payload effect: {}",
                        slot.as_str()
                    )));
                }
            }
            if let Some(slot) = &projection.stdout_emissions {
                if !names.insert(slot.as_str().to_string()) {
                    return Err(NormalizeError::InvalidPayloadProjection(format!(
                        "stdout slot collision: {}",
                        slot.as_str()
                    )));
                }
            }
        }
        if form.stream_contract.is_some_and(|c| c.stdout_from_payload)
            && (form.payload_projections.is_empty()
                || form
                    .payload_projections
                    .iter()
                    .any(|p| p.stdout_emissions.is_none()))
        {
            return Err(NormalizeError::InvalidPayloadProjection(
                "stdout_from_payload requires output facts from every payload projection".into(),
            ));
        }
    }
    Ok(())
}

fn normalize_value_projection(
    raw: crate::RawValueProjection,
) -> Result<crate::ValueProjection, NormalizeError> {
    use crate::{
        ProjectionAbsentPolicy, RawProjectionAbsentPolicy, RawValueProjection, ValueProjection,
    };
    match raw {
        RawValueProjection::Identity => Ok(ValueProjection::Identity),
        RawValueProjection::Unknown => Ok(ValueProjection::Unknown),
        RawValueProjection::DescriptorPath => Ok(ValueProjection::DescriptorPath),
        RawValueProjection::AvReportFilename { program } => {
            ensure_non_empty(&program, "parameters.value_projection.program")?;
            Ok(ValueProjection::AvReportFilename { program })
        }
        RawValueProjection::TomlString { key } => {
            ensure_non_empty(&key, "parameters.value_projection.key")?;
            Ok(ValueProjection::TomlString { key })
        }
        RawValueProjection::PrefixBefore {
            delimiter,
            if_absent,
        } => {
            ensure_non_empty(&delimiter, "parameters.value_projection.delimiter")?;
            Ok(ValueProjection::PrefixBefore {
                delimiter,
                if_absent: match if_absent {
                    RawProjectionAbsentPolicy::Original => ProjectionAbsentPolicy::Original,
                    RawProjectionAbsentPolicy::Unknown => ProjectionAbsentPolicy::Unknown,
                },
            })
        }
        RawValueProjection::KeyValue { separator, key } => {
            ensure_non_empty(&separator, "parameters.value_projection.separator")?;
            ensure_non_empty(&key, "parameters.value_projection.key")?;
            if key.contains(&separator) {
                return Err(NormalizeError::InvalidValueProjection(
                    "projection key must not contain its separator".into(),
                ));
            }
            Ok(ValueProjection::KeyValue { separator, key })
        }
    }
}

fn normalize_cardinality(raw: RawCardinality) -> Cardinality {
    match raw {
        RawCardinality::RequiredOne => Cardinality::RequiredOne,
        RawCardinality::OptionalOne => Cardinality::OptionalOne,
        RawCardinality::RequiredMany => Cardinality::RequiredMany,
        RawCardinality::OptionalMany => Cardinality::OptionalMany,
    }
}

fn normalize_binding(raw: RawBindingSpec) -> Result<BindingSpec, NormalizeError> {
    match raw {
        RawBindingSpec::ArgumentRegionCommand { region } => {
            Ok(BindingSpec::ArgumentRegionCommand(region))
        }
        RawBindingSpec::ArgumentRegionArgs { region } => {
            Ok(BindingSpec::ArgumentRegionArgs(region))
        }
        RawBindingSpec::NextPositional => Ok(BindingSpec::NextPositional),
        RawBindingSpec::NextPositionalAfterDashDash => Ok(BindingSpec::NextPositionalAfterDashDash),
        RawBindingSpec::PositionalAt { index } => Ok(BindingSpec::PositionalAt(index)),
        RawBindingSpec::PositionalGroups { group_size, member } => {
            if !(2..=256).contains(&group_size) || member >= group_size {
                return Err(NormalizeError::InvalidPositionalGroup(
                    "group_size must be 2..=256 and member must be smaller than group_size".into(),
                ));
            }
            Ok(BindingSpec::PositionalGroups { group_size, member })
        }
        RawBindingSpec::RemainingPositionals => Ok(BindingSpec::RemainingPositionals),
        RawBindingSpec::RemainingPositionalsAfterDashDash => {
            Ok(BindingSpec::RemainingPositionalsAfterDashDash)
        }
        RawBindingSpec::RemainingPositionalsBeforeLast => {
            Ok(BindingSpec::RemainingPositionalsBeforeLast)
        }
        RawBindingSpec::RemainingArgs => Ok(BindingSpec::RemainingArgs),
        RawBindingSpec::ArgsUntilLiteral {
            terminator,
            include_terminator,
        } => {
            ensure_non_empty(&terminator, "parameters.binding.terminator")?;
            Ok(BindingSpec::ArgsUntilLiteral {
                terminator,
                include_terminator,
            })
        }
        RawBindingSpec::LastPositional => Ok(BindingSpec::LastPositional),
        RawBindingSpec::LastPositionalBeforeLast => Ok(BindingSpec::LastPositionalBeforeLast),
        RawBindingSpec::FollowingFlag { flag, operand_mode } => {
            ensure_non_empty(&flag, "parameters.binding.flag")?;
            Ok(BindingSpec::FollowingFlag {
                flag_name: FlagName::new(flag),
                operand_mode: normalize_flag_operand_mode(operand_mode),
            })
        }
        RawBindingSpec::FollowingMatchedFlag { operand_mode } => {
            Ok(BindingSpec::FollowingMatchedFlag {
                operand_mode: normalize_flag_operand_mode(operand_mode),
            })
        }
        RawBindingSpec::ArgsWithPrefix {
            prefix,
            before_dash_dash,
        } => {
            ensure_non_empty(&prefix, "binding.prefix")?;
            Ok(if before_dash_dash {
                BindingSpec::ArgsWithPrefixBeforeDashDash(prefix)
            } else {
                BindingSpec::ArgsWithPrefix(prefix)
            })
        }
        RawBindingSpec::LeadingPositionalsWhile { matcher } => Ok(
            BindingSpec::LeadingPositionalsWhile(normalize_value_matcher(matcher)?),
        ),
        RawBindingSpec::PositionalsMatching { matcher } => Ok(BindingSpec::PositionalsMatching(
            normalize_value_matcher(matcher)?,
        )),
        RawBindingSpec::PositionalsNotPrefixed {
            prefix,
            except_literals,
        } => {
            ensure_non_empty(&prefix, "binding.prefix")?;
            let mut seen = BTreeSet::new();
            if prefix.contains('\0')
                || except_literals.iter().any(|value| {
                    !value.starts_with(&prefix) || value.contains('\0') || !seen.insert(value)
                })
            {
                return Err(NormalizeError::InvalidPositionalFilter(
                    "prefix must exclude NUL; literal exceptions must be unique, NUL-free and start with the excluded prefix".into()));
            }
            Ok(BindingSpec::PositionalsNotPrefixed {
                prefix,
                except_literals,
            })
        }
        RawBindingSpec::LeadingPositionalsBeforeModifier { modifier } => {
            ensure_non_empty(&modifier, "binding.modifier")?;
            Ok(BindingSpec::LeadingPositionalsBeforeModifier(
                ModifierId::new(modifier),
            ))
        }
    }
}

fn normalize_flag_operand_mode(raw: RawFlagOperandMode) -> FlagOperandMode {
    match raw {
        RawFlagOperandMode::WordAttached => FlagOperandMode::WordAttached,
        RawFlagOperandMode::OptionalWordAttached => FlagOperandMode::OptionalWordAttached,
        RawFlagOperandMode::WordAttachedOrNextArg => FlagOperandMode::WordAttachedOrNextArg,
        RawFlagOperandMode::NextPositional => FlagOperandMode::NextPositional,
        RawFlagOperandMode::NextArg => FlagOperandMode::NextArg,
        RawFlagOperandMode::ZipPatternList => FlagOperandMode::ZipPatternList,
        RawFlagOperandMode::OptionalNextArg => FlagOperandMode::OptionalNextArg,
        RawFlagOperandMode::SecondArg => FlagOperandMode::SecondArg,
        RawFlagOperandMode::FirstOfTwoArgs => FlagOperandMode::FirstOfTwoArgs,
        RawFlagOperandMode::InlineOnly => FlagOperandMode::InlineOnly,
        RawFlagOperandMode::OptionalInlineOnly => FlagOperandMode::OptionalInlineOnly,
        RawFlagOperandMode::OptionalInlineOrShortAttached => {
            FlagOperandMode::OptionalInlineOrShortAttached
        }
        RawFlagOperandMode::OptionalShortOctalPrefix => FlagOperandMode::OptionalShortOctalPrefix,
        RawFlagOperandMode::InlineOrShortAttached => FlagOperandMode::InlineOrShortAttached,
        RawFlagOperandMode::NextPositionalAfterDashDash => {
            FlagOperandMode::NextPositionalAfterDashDash
        }
    }
}

fn normalize_value_matcher(raw: RawValueMatcher) -> Result<ValueMatcher, NormalizeError> {
    match raw {
        RawValueMatcher::StructuredValueContext { context } => Ok(
            ValueMatcher::StructuredValueContext(normalize_structured_value_context(context)),
        ),
        RawValueMatcher::Literal { value } => Ok(ValueMatcher::Literal(value)),
        RawValueMatcher::BasenameContainsDot => Ok(ValueMatcher::BasenameContainsDot),
        RawValueMatcher::AsciiCaseInsensitiveLiterals { values } => {
            if values.is_empty() {
                return Err(NormalizeError::EmptyIdentifier {
                    field: "value_matcher.values",
                });
            }
            for value in &values {
                ensure_non_empty(value, "value_matcher.values")?;
            }
            Ok(ValueMatcher::AsciiCaseInsensitiveLiterals(values))
        }
        RawValueMatcher::RegexPattern { pattern } => {
            ensure_non_empty(&pattern, "value_matcher.pattern")?;
            regex::Regex::new(&pattern)
                .map_err(|_| NormalizeError::InvalidRegexPattern(pattern.clone()))?;
            Ok(ValueMatcher::RegexPattern(pattern))
        }
    }
}

fn normalize_value_constraint(raw: RawValueConstraint) -> Result<ValueConstraint, NormalizeError> {
    Ok(match raw {
        RawValueConstraint::ExcludeLiteral { value } => ValueConstraint::ExcludeLiteral(value),
        RawValueConstraint::RequireMatch { pattern } => {
            ensure_non_empty(&pattern, "value_constraint.require_match.pattern")?;
            let anchored = format!("\\A(?:{pattern})\\z");
            let regex = crate::CompiledOperandRegex::compile(&anchored)
                .map_err(|_| NormalizeError::InvalidRegexPattern(pattern))?;
            ValueConstraint::RequireMatch(regex)
        }
    })
}

fn normalize_implicit_input(raw: RawImplicitInput) -> Result<ImplicitInput, NormalizeError> {
    Ok(ImplicitInput {
        source: normalize_implicit_input_source(raw.source),
        semantic: normalize_semantic(raw.semantic)?,
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn normalize_implicit_input_source(raw: RawImplicitInputSource) -> ImplicitInputSource {
    match raw {
        RawImplicitInputSource::StdinPayload => ImplicitInputSource::StdinPayload,
        RawImplicitInputSource::StdinData => ImplicitInputSource::StdinData,
        RawImplicitInputSource::InteractiveSession => ImplicitInputSource::InteractiveSession,
        RawImplicitInputSource::InheritedEnvironment => ImplicitInputSource::InheritedEnvironment,
    }
}

fn normalize_semantic(raw: RawSemanticType) -> Result<SemanticType, NormalizeError> {
    match raw {
        RawSemanticType::PlainValue => Ok(SemanticType::PlainValue),
        RawSemanticType::Path { role, purpose } => Ok(SemanticType::Path(PathSemantic {
            role: normalize_path_role(role),
            purpose: purpose.map(normalize_path_purpose),
        })),
        RawSemanticType::Payload {
            language,
            source,
            recursive,
        } => Ok(SemanticType::Payload(PayloadSemantic {
            language: normalize_payload_language(language),
            source: normalize_payload_source(source),
            recursive,
        })),
        RawSemanticType::CommandRef { dispatch } => {
            Ok(SemanticType::CommandRef(CommandRefSemantic {
                dispatch: normalize_dispatch_kind(dispatch),
            }))
        }
        RawSemanticType::StructuredValue { context } => {
            Ok(SemanticType::StructuredValue(StructuredValueSemantic {
                context: normalize_structured_value_context(context),
            }))
        }
        RawSemanticType::Endpoint {
            endpoint_kind,
            usage,
        } => Ok(SemanticType::Endpoint(EndpointSemantic {
            kind: normalize_endpoint_kind(endpoint_kind),
            usage: normalize_endpoint_usage(usage),
        })),
        RawSemanticType::PackageLocator {
            manager,
            locator_kinds,
        } => Ok(SemanticType::PackageLocator(PackageLocatorSemantic {
            manager: normalize_package_manager_kind(manager),
            locator_kinds: locator_kinds
                .into_iter()
                .map(normalize_package_locator_kind)
                .collect(),
        })),
        RawSemanticType::InProcessCodeLoad { load_kind } => {
            Ok(SemanticType::InProcessCodeLoad(InProcessCodeLoadSemantic {
                load_kind: normalize_in_process_code_load_kind(load_kind),
            }))
        }
        RawSemanticType::ProcessTarget {
            target_kind,
            broad_match,
        } => Ok(SemanticType::ProcessTarget(ProcessTargetSemantic {
            kind: normalize_process_target_kind(target_kind),
            broad_match,
        })),
    }
}

fn normalize_path_role(raw: RawPathRole) -> PathRole {
    match raw {
        RawPathRole::Read => PathRole::Read,
        RawPathRole::Write => PathRole::Write,
        RawPathRole::MetadataMutation => PathRole::MetadataMutation,
        RawPathRole::Target => PathRole::Target,
        RawPathRole::Config => PathRole::Config,
        RawPathRole::CwdAnchor => PathRole::CwdAnchor,
    }
}

fn normalize_path_purpose(raw: RawPathPurpose) -> PathPurpose {
    match raw {
        RawPathPurpose::IncidentalCache => PathPurpose::IncidentalCache,
        RawPathPurpose::GenericOperand => PathPurpose::GenericOperand,
        RawPathPurpose::AuxiliaryInput => PathPurpose::AuxiliaryInput,
        RawPathPurpose::ScriptSource => PathPurpose::ScriptSource,
        RawPathPurpose::InProcessCode => PathPurpose::InProcessCode,
        RawPathPurpose::StartupConfig => PathPurpose::StartupConfig,
        RawPathPurpose::ProjectConfig => PathPurpose::ProjectConfig,
        RawPathPurpose::ToolConfig => PathPurpose::ToolConfig,
        RawPathPurpose::TaskConfig => PathPurpose::TaskConfig,
        RawPathPurpose::WorkingDirectory => PathPurpose::WorkingDirectory,
    }
}

fn normalize_payload_language(raw: RawPayloadLanguage) -> PayloadLanguage {
    match raw {
        RawPayloadLanguage::Opaque => PayloadLanguage::Opaque,
        RawPayloadLanguage::Bash => PayloadLanguage::Bash,
        RawPayloadLanguage::Sh => PayloadLanguage::Sh,
        RawPayloadLanguage::Dash => PayloadLanguage::Dash,
        RawPayloadLanguage::Python => PayloadLanguage::Python,
        RawPayloadLanguage::Perl => PayloadLanguage::Perl,
        RawPayloadLanguage::Javascript => PayloadLanguage::Javascript,
        RawPayloadLanguage::SqliteCli => PayloadLanguage::SqliteCli,
        RawPayloadLanguage::MysqlCli => PayloadLanguage::MysqlCli,
    }
}

fn normalize_payload_source(raw: RawPayloadSource) -> PayloadSource {
    match raw {
        RawPayloadSource::InlineString => PayloadSource::InlineString,
        RawPayloadSource::ScriptFileRef => PayloadSource::ScriptFileRef,
        RawPayloadSource::Stdin => PayloadSource::Stdin,
        RawPayloadSource::Interactive => PayloadSource::Interactive,
        RawPayloadSource::DynamicReference => PayloadSource::DynamicReference,
    }
}

fn normalize_dispatch_kind(raw: RawDispatchKind) -> DispatchKind {
    match raw {
        RawDispatchKind::CommandName => DispatchKind::CommandName,
        RawDispatchKind::WrapperCommand => DispatchKind::WrapperCommand,
        RawDispatchKind::ShellPayload => DispatchKind::ShellPayload,
        RawDispatchKind::InterpreterModule => DispatchKind::InterpreterModule,
    }
}

fn normalize_structured_value_context(raw: RawStructuredValueContext) -> StructuredValueContext {
    match raw {
        RawStructuredValueContext::AvFiltergraph => StructuredValueContext::AvFiltergraph,
        RawStructuredValueContext::Regex => StructuredValueContext::Regex,
        RawStructuredValueContext::SedScript => StructuredValueContext::SedScript,
        RawStructuredValueContext::AwkProgram => StructuredValueContext::AwkProgram,
        RawStructuredValueContext::FormatString => StructuredValueContext::FormatString,
        RawStructuredValueContext::DateExpression => StructuredValueContext::DateExpression,
        RawStructuredValueContext::NumericQuantity => StructuredValueContext::NumericQuantity,
        RawStructuredValueContext::PathExpression => StructuredValueContext::PathExpression,
        RawStructuredValueContext::EnvAssignment => StructuredValueContext::EnvAssignment,
        RawStructuredValueContext::RemoteSpec => StructuredValueContext::RemoteSpec,
        RawStructuredValueContext::OwnerGroupSpec => StructuredValueContext::OwnerGroupSpec,
    }
}

fn normalize_endpoint_kind(raw: RawEndpointKind) -> EndpointKind {
    match raw {
        RawEndpointKind::Url => EndpointKind::Url,
        RawEndpointKind::HostPort => EndpointKind::HostPort,
        RawEndpointKind::SocketPath => EndpointKind::SocketPath,
        RawEndpointKind::RemoteSpec => EndpointKind::RemoteSpec,
        RawEndpointKind::EmailAddress => EndpointKind::EmailAddress,
    }
}

fn normalize_endpoint_usage(raw: RawEndpointUsage) -> EndpointUsage {
    match raw {
        RawEndpointUsage::FetchSource => EndpointUsage::FetchSource,
        RawEndpointUsage::TransportTarget => EndpointUsage::TransportTarget,
        RawEndpointUsage::UploadTarget => EndpointUsage::UploadTarget,
        RawEndpointUsage::ControlPlane => EndpointUsage::ControlPlane,
        RawEndpointUsage::GenericEndpoint => EndpointUsage::GenericEndpoint,
    }
}

fn normalize_package_manager_kind(raw: RawPackageManagerKind) -> PackageManagerKind {
    match raw {
        RawPackageManagerKind::Pip => PackageManagerKind::Pip,
        RawPackageManagerKind::Uv => PackageManagerKind::Uv,
        RawPackageManagerKind::Apt => PackageManagerKind::Apt,
        RawPackageManagerKind::Conan => PackageManagerKind::Conan,
        RawPackageManagerKind::Conda => PackageManagerKind::Conda,
        RawPackageManagerKind::Npm => PackageManagerKind::Npm,
        RawPackageManagerKind::Yum => PackageManagerKind::Yum,
        RawPackageManagerKind::Rpm => PackageManagerKind::Rpm,
        RawPackageManagerKind::Brew => PackageManagerKind::Brew,
    }
}

fn normalize_package_locator_kind(raw: RawPackageLocatorKind) -> PackageLocatorKind {
    match raw {
        RawPackageLocatorKind::RegistryRef => PackageLocatorKind::RegistryRef,
        RawPackageLocatorKind::LocalPath => PackageLocatorKind::LocalPath,
        RawPackageLocatorKind::DirectUrl => PackageLocatorKind::DirectUrl,
        RawPackageLocatorKind::VcsUrl => PackageLocatorKind::VcsUrl,
        RawPackageLocatorKind::RequirementFile => PackageLocatorKind::RequirementFile,
        RawPackageLocatorKind::UnknownDynamic => PackageLocatorKind::UnknownDynamic,
    }
}

fn normalize_process_target_kind(raw: RawProcessTargetKind) -> ProcessTargetKind {
    match raw {
        RawProcessTargetKind::Pid => ProcessTargetKind::Pid,
        RawProcessTargetKind::ProcessName => ProcessTargetKind::ProcessName,
        RawProcessTargetKind::ProcessPattern => ProcessTargetKind::ProcessPattern,
        RawProcessTargetKind::JobSpec => ProcessTargetKind::JobSpec,
        RawProcessTargetKind::Unknown => ProcessTargetKind::Unknown,
    }
}

fn normalize_in_process_code_load_kind(
    raw: RawInProcessCodeLoadKind,
) -> caushell_types::InProcessCodeLoadKind {
    match raw {
        RawInProcessCodeLoadKind::ModuleName => caushell_types::InProcessCodeLoadKind::ModuleName,
        RawInProcessCodeLoadKind::Path => caushell_types::InProcessCodeLoadKind::Path,
        RawInProcessCodeLoadKind::PluginName => caushell_types::InProcessCodeLoadKind::PluginName,
        RawInProcessCodeLoadKind::LibraryPath => caushell_types::InProcessCodeLoadKind::LibraryPath,
        RawInProcessCodeLoadKind::AgentPath => caushell_types::InProcessCodeLoadKind::AgentPath,
        RawInProcessCodeLoadKind::Unknown => caushell_types::InProcessCodeLoadKind::Unknown,
    }
}

fn normalize_effect(raw: RawEffect) -> Result<Effect, NormalizeError> {
    let kind = normalize_effect_kind(raw.kind);
    let target = normalize_effect_target(raw.target)?;
    if let Some(contract) = &raw.path_list {
        if !matches!(
            target,
            EffectTarget::ImplicitInput(ImplicitInputSource::StdinData)
        ) && !(kind == EffectKind::ReadPath && matches!(target, EffectTarget::Slot(_)))
            || !matches!(
                kind,
                EffectKind::ReadPath
                    | EffectKind::WritePath
                    | EffectKind::DeletePath
                    | EffectKind::MovePath
                    | EffectKind::ChangeMode
                    | EffectKind::ChangeOwner
                    | EffectKind::ChangeGroup
                    | EffectKind::MetadataMutation
            )
        {
            return Err(NormalizeError::InvalidPathList(
                "path_list requires a filesystem effect on stdin_data or a read_path effect on a filename-list slot".into(),
            ));
        }
        if contract
            .nul_modifier
            .as_ref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(NormalizeError::InvalidPathList(
                "nul_modifier must be nonempty".into(),
            ));
        }
    }
    if raw.host_risk.as_ref().is_some_and(|risk| {
        risk.semantic_class == Some(RawHostRiskSemanticClass::FileContentErasureTarget)
    }) && (kind != EffectKind::WritePath
        || !matches!(
            target,
            EffectTarget::Slot(_)
                | EffectTarget::DerivedPath(_)
                | EffectTarget::ConfiguredPath(_)
                | EffectTarget::ToolConventionPath(_)
        ))
    {
        return Err(NormalizeError::InvalidPathAccess(
            "file_content_erasure_target requires a filesystem write_path target".into(),
        ));
    }
    if let Some(scope) = &raw.input_scope {
        if kind != EffectKind::NetworkEndpoint || !matches!(target, EffectTarget::Slot(_)) {
            return Err(NormalizeError::InvalidEndpointInputScope(
                "input_scope is exclusive to a slotted network_endpoint effect".into(),
            ));
        }
        let mut slots = std::collections::BTreeSet::new();
        for slot in &scope.slots {
            if slot.trim().is_empty() || !slots.insert(slot) {
                return Err(NormalizeError::InvalidEndpointInputScope(
                    "input_scope slots must be nonempty and unique".into(),
                ));
            }
        }
    }
    if raw.path_scope.is_some()
        && (!matches!(
            kind,
            EffectKind::ReadPath
                | EffectKind::WritePath
                | EffectKind::DeletePath
                | EffectKind::MovePath
                | EffectKind::ChangeMode
                | EffectKind::ChangeOwner
                | EffectKind::ChangeGroup
                | EffectKind::MetadataMutation
                | EffectKind::TargetPath
        ) || !matches!(
            target,
            EffectTarget::Slot(_) | EffectTarget::ConfiguredPath(_) | EffectTarget::ToolConventionPath(_)
        ) || raw.path_access.is_some())
    {
        return Err(NormalizeError::InvalidPathScope(
            "subtree requires a filesystem target, not a content open".into(),
        ));
    }
    if raw.runtime_input_binding.is_some() && kind != EffectKind::BindVariableFromRuntimeInput {
        return Err(NormalizeError::InvalidVariableTarget(
            "runtime_input_binding requires bind_variable_from_runtime_input".into(),
        ));
    }
    if matches!(target, EffectTarget::VariableName(_))
        && kind != EffectKind::BindVariableFromRuntimeInput
    {
        return Err(NormalizeError::InvalidVariableTarget(
            "variable_name targets are exclusive to bind_variable_from_runtime_input".into(),
        ));
    }
    if matches!(
        kind,
        EffectKind::ConsumeAuxiliaryValue | EffectKind::ConsumeAuxiliaryEnvironment
    ) && !matches!(target, EffectTarget::Slot(_))
    {
        return Err(NormalizeError::InvalidVariableTarget(
            "auxiliary input effects require a declared slot target".into(),
        ));
    }
    if let Some(effect) = raw.namespace_effect {
        let valid = (raw.path_scope.is_none()
            || effect == caushell_types::PathNamespaceEffect::EntryRelocation
                && kind == EffectKind::WritePath)
            && match effect {
                caushell_types::PathNamespaceEffect::EntryRelocation => {
                    matches!(kind, EffectKind::MovePath | EffectKind::WritePath)
                        && matches!(target, EffectTarget::Slot(_))
                }
                caushell_types::PathNamespaceEffect::EntryReplacementBackup => {
                    kind == EffectKind::WritePath
                        && matches!(target, EffectTarget::Slot(_))
                        && raw.path_access.is_none()
                }
                caushell_types::PathNamespaceEffect::EntryRemoval => {
                    matches!(kind, EffectKind::MovePath | EffectKind::DeletePath)
                        && matches!(target, EffectTarget::Slot(_))
                }
                caushell_types::PathNamespaceEffect::DirectoryCreate => {
                    kind == EffectKind::WritePath
                        && matches!(
                            target,
                            EffectTarget::Slot(_) | EffectTarget::ToolConventionPath(_)
                        )
                }
                caushell_types::PathNamespaceEffect::RegularFileWrite => {
                    kind == EffectKind::WritePath
                        && match &target {
                            EffectTarget::Slot(_) | EffectTarget::ToolConventionPath(_) => true,
                            // A configured target can fall back to directory roots,
                            // not exact file names. The contract must cover that
                            // branch even when a scalar primary source is declared.
                            EffectTarget::ConfiguredPath(path) => {
                                path.fallback_parent_slots.is_empty()
                            }
                            _ => false,
                        }
                }
                caushell_types::PathNamespaceEffect::DirectoryTreeWrite => {
                    kind == EffectKind::WritePath
                        && (matches!(target, EffectTarget::ConfiguredPath(_))
                            || matches!(&target, EffectTarget::DerivedPath(path)
                            if path.rule == caushell_types::DerivedPathRule::SiblingFiles))
                }
                caushell_types::PathNamespaceEffect::ExistingFileMetadata => {
                    kind == EffectKind::MetadataMutation
                        && raw.path_list.is_some()
                        && target == EffectTarget::ImplicitInput(ImplicitInputSource::StdinData)
                }
            };
        if !valid {
            return Err(NormalizeError::InvalidPathAccess(
                "namespace effect does not match its declared write target shape".into(),
            ));
        }
    }
    if raw.path_access.is_some()
        && (!matches!(kind, EffectKind::ReadPath | EffectKind::WritePath)
            || !(matches!(target, EffectTarget::Slot(_) | EffectTarget::DerivedPath(_))
                || raw.path_list.is_some()))
    {
        return Err(NormalizeError::InvalidPathAccess(
            "content_open requires a read_path/write_path effect with a slot, derived path or filename-list target"
                .into(),
        ));
    }
    if kind == EffectKind::SetExecutionWorkingDirectory
        && !matches!(target, EffectTarget::ConfiguredPath(_))
    {
        return Err(NormalizeError::InvalidConfiguredPath(
            "set_execution_working_directory requires a configured_path target".into(),
        ));
    }
    if (kind == EffectKind::ListenNetwork) != matches!(target, EffectTarget::NetworkListener(_)) {
        return Err(NormalizeError::InvalidConfiguredPath(
            "listen_network requires a network_listener target, exclusively".into(),
        ));
    }
    if let EffectTarget::ConfiguredPath(path) = &target {
        if !path.fallback_parent_slots.is_empty() && kind != EffectKind::WritePath {
            return Err(NormalizeError::InvalidConfiguredPath(
                "fallback_parent_slots requires a write_path output family".into(),
            ));
        }
        if !matches!(
            kind,
            EffectKind::ReadPath
                | EffectKind::WritePath
                | EffectKind::DeletePath
                | EffectKind::TargetPath
                | EffectKind::LoadConfig
                | EffectKind::ExecutePayload
                | EffectKind::SetExecutionWorkingDirectory
        ) {
            return Err(NormalizeError::InvalidConfiguredPath(
                "configured_path requires a filesystem effect or executable program input".into(),
            ));
        }
        if path.missing == crate::ConfiguredPathMissing::IncidentalCache
            && (kind != EffectKind::WritePath || path.purpose != Some(PathPurpose::IncidentalCache))
        {
            return Err(NormalizeError::InvalidConfiguredPath("incidental_cache fallback is only valid for cache writes, not deletion or explicit targets".into()));
        }
    }
    let surface = normalize_effect_surface(kind, raw.surface)?;
    let repository_operation = normalize_repository_operation(kind, raw.repository_operation)?;
    if (!raw.resource_unless_modifiers.is_empty()
        || !raw.resource_environment_absent.is_empty()
        || raw.direct_loopback_unless_modifiers.is_some())
        && raw
            .state_operation
            .is_none_or(|operation| operation.resource.is_none())
    {
        return Err(NormalizeError::InvalidStateOperation(
            "resource prerequisites require a resource selector".into(),
        ));
    }
    if let Some(operation) = &raw.state_operation {
        if raw.direct_loopback_unless_modifiers.is_some()
            && (operation.operation != caushell_types::StateOperationKind::Mutate
                || operation.resource != Some(caushell_types::StateResourceSelector::RequestEndpoints))
        {
            return Err(NormalizeError::InvalidStateOperation(
                "direct HTTP loopback policy requires a request-endpoint mutation".into(),
            ));
        }
        if operation.resource.is_some()
            && operation.domain != caushell_types::StateOperationDomain::RemoteResource
        {
            return Err(NormalizeError::InvalidStateOperation(
                "network resource selectors require remote_resource".into(),
            ));
        }
        if let Some(caushell_types::StateResourceSelector::Endpoint { usage }) = operation.resource
        {
            if operation.domain != caushell_types::StateOperationDomain::RemoteResource
                || !matches!(
                    usage,
                    caushell_types::ProvenanceEndpointUsage::UploadTarget
                        | caushell_types::ProvenanceEndpointUsage::FetchSource
                        | caushell_types::ProvenanceEndpointUsage::ControlPlane
                )
            {
                return Err(NormalizeError::InvalidStateOperation("endpoint resource selectors require remote_resource and a logical endpoint usage".into()));
            }
        }
    }
    for name in &raw.resource_environment_absent {
        if name.is_empty()
            || name.len() > 256
            || !name
                .bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || i > 0 && b.is_ascii_digit())
        {
            return Err(NormalizeError::InvalidStateOperation(
                "invalid resource environment prerequisite".into(),
            ));
        }
    }
    if raw.resource_namespace.is_some() && kind != EffectKind::DispatchCommand {
        return Err(NormalizeError::InvalidStateOperation(
            "resource_namespace requires a dispatch_command effect".into(),
        ));
    }
    let state_operation = match (kind, raw.state_operation) {
        (EffectKind::StateOperation, Some(operation)) if matches!(target, EffectTarget::None) => Some(operation),
        (EffectKind::StateOperation, _) => return Err(NormalizeError::InvalidStateOperation(
            "state_operation requires a domain, operation class and target none; external state is not a filesystem path".into())),
        (_, Some(_)) => return Err(NormalizeError::InvalidStateOperation(
            "state_operation metadata is exclusive to state_operation effects".into())),
        (_, None) => None,
    };
    let database_operation = match (kind, raw.database_operation) {
        (EffectKind::DatabaseOperation, Some(operation)) if matches!(target, EffectTarget::None) => Some(operation),
        (EffectKind::DatabaseOperation, _) => return Err(NormalizeError::InvalidDatabaseOperation(
            "database_operation requires an operation class and target none; keys are not filesystem paths".into())),
        (_, Some(_)) => return Err(NormalizeError::InvalidDatabaseOperation(
            "database_operation metadata is exclusive to database_operation effects".into())),
        (_, None) => None,
    };
    let terminal_session_operation = match (kind, raw.terminal_session_operation) {
        (EffectKind::TerminalSessionOperation, Some(operation)) if matches!(target, EffectTarget::None) => Some(operation),
        (EffectKind::TerminalSessionOperation, _) => return Err(NormalizeError::InvalidTerminalSessionOperation(
            "terminal_session_operation requires an operation class and target none; session identity is not a filesystem path".into())),
        (_, Some(_)) => return Err(NormalizeError::InvalidTerminalSessionOperation(
            "terminal_session_operation metadata is exclusive to terminal_session_operation effects".into())),
        (_, None) => None,
    };

    let shell_job_operation = match (kind, raw.shell_job_operation) {
        (EffectKind::ShellJobOperation, Some(operation)) if matches!(target, EffectTarget::None) => Some(operation),
        (EffectKind::ShellJobOperation, _) => return Err(NormalizeError::InvalidShellJobOperation(
            "shell_job_operation requires an operation class and target none; job identities are not filesystem paths".into())),
        (_, Some(_)) => return Err(NormalizeError::InvalidShellJobOperation(
            "shell_job_operation metadata is exclusive to shell_job_operation effects".into())),
        (_, None) => None,
    };

    Ok(Effect {
        resource_namespace: raw.resource_namespace,
        resource_unless_modifiers: raw.resource_unless_modifiers,
        resource_environment_absent: raw.resource_environment_absent,
        direct_loopback_unless_modifiers: raw.direct_loopback_unless_modifiers,
        runtime_input_binding: raw.runtime_input_binding,
        input_scope: raw.input_scope,
        path_list: raw.path_list,
        kind,
        target,
        path_access: raw.path_access,
        namespace_effect: raw.namespace_effect,
        path_scope: raw.path_scope.map(|scope| match scope {
            crate::RawPathScope::Subtree {
                escape_modifiers,
                narrowing_modifiers,
            } => crate::PathScope::Subtree {
                escape_modifiers: escape_modifiers.into_iter().map(ModifierId::new).collect(),
                narrowing_modifiers: narrowing_modifiers
                    .into_iter()
                    .map(ModifierId::new)
                    .collect(),
            },
        }),
        interactive_escape_surface: surface,
        catastrophic: normalize_catastrophic_effect_metadata(raw.catastrophic)?,
        host_risk: normalize_host_risk_effect_metadata(raw.host_risk)?,
        repository_operation,
        state_operation,
        database_operation,
        terminal_session_operation,
        shell_job_operation,
        extensions: normalize_extensions(raw.extensions)?,
    })
}

/// Input contracts reference declarations in the current invocation grammar.
fn validate_effect_input_contracts(
    forms: &[Form],
    modifiers: &[Modifier],
) -> Result<(), NormalizeError> {
    fn slots<'a>(parameters: impl Iterator<Item = &'a Parameter>) -> BTreeSet<String> {
        let mut result = BTreeSet::new();
        for parameter in parameters {
            result.insert(parameter.name.as_str().to_string());
            if let Some(projection) = &parameter.structured_projection {
                for target in projection
                    .branches
                    .iter()
                    .filter_map(|b| b.target.as_ref())
                    .chain(projection.fallback.iter())
                {
                    result.insert(target.name.as_str().to_string());
                }
            }
        }
        result
    }
    let modifier_slots = slots(modifiers.iter().flat_map(|m| &m.parameters));
    let validate = |effects: &[Effect], available: &BTreeSet<String>| {
        for effect in effects {
            for name in effect.resource_unless_modifiers.iter().chain(
                effect.direct_loopback_unless_modifiers.iter().flatten(),
            ) {
                if !modifiers.iter().any(|m| m.id.as_str() == name) {
                    return Err(NormalizeError::InvalidStateOperation(format!(
                        "undeclared resource prerequisite modifier {name:?}"
                    )));
                }
            }
            if let EffectTarget::Dispatch(target) = &effect.target {
                for entry in &target.generated_environment {
                    let crate::GeneratedEnvironmentValue::AlphanumericFileName {
                        prefix_slot,
                        suffix_slot,
                        ..
                    } = &entry.value;
                    for name in std::iter::once(prefix_slot).chain(suffix_slot.iter()) {
                        if !available.contains(name) {
                            return Err(NormalizeError::InvalidConfiguredPath(format!(
                                "undeclared generated environment slot {name:?}"
                            )));
                        }
                    }
                }
            }
            if effect.path_list.is_some()
                && let EffectTarget::Slot(slot) = &effect.target
            {
                if !available.contains(slot.as_str()) {
                    return Err(NormalizeError::InvalidPathList(format!(
                        "undeclared filename-list source slot {:?}",
                        slot.as_str()
                    )));
                }
                if !effects.iter().any(|source| {
                    source.kind == EffectKind::ReadPath
                        && source.target == effect.target
                        && source.path_list.is_none()
                }) {
                    return Err(NormalizeError::InvalidPathList(format!(
                        "filename-list source {:?} requires its own direct read_path effect",
                        slot.as_str()
                    )));
                }
            }
            if let Some(name) = effect
                .path_list
                .as_ref()
                .and_then(|list| list.nul_modifier.as_ref())
            {
                if !modifiers
                    .iter()
                    .any(|modifier| modifier.id.as_str() == name)
                {
                    return Err(NormalizeError::InvalidPathList(format!(
                        "undeclared nul_modifier {name:?}"
                    )));
                }
            }
            if let Some(scope) = &effect.input_scope {
                for name in &scope.slots {
                    if !available.contains(name) {
                        return Err(NormalizeError::InvalidEndpointInputScope(format!(
                            "undeclared input slot {name:?}"
                        )));
                    }
                }
            }
        }
        Ok(())
    };
    for form in forms {
        let mut available = modifier_slots.clone();
        available.extend(slots(form.parameters.iter()));
        validate(&form.effects, &available)?;
    }
    let mut all_slots = modifier_slots;
    all_slots.extend(slots(forms.iter().flat_map(|f| &f.parameters)));
    for modifier in modifiers {
        validate(&modifier.effects, &all_slots)?;
    }
    Ok(())
}

fn normalize_repository_operation(
    kind: EffectKind,
    raw: Option<RawRepositoryOperationKind>,
) -> Result<Option<caushell_types::RepositoryOperationKind>, NormalizeError> {
    match (kind, raw) {
        (EffectKind::RepositoryOperation, Some(operation)) => Ok(Some(match operation {
            RawRepositoryOperationKind::TrackedWorktreeDiscard => {
                caushell_types::RepositoryOperationKind::TrackedWorktreeDiscard
            }
            RawRepositoryOperationKind::UntrackedWorktreeDelete => {
                caushell_types::RepositoryOperationKind::UntrackedWorktreeDelete
            }
            RawRepositoryOperationKind::ForcedWorktreeSwitch => {
                caushell_types::RepositoryOperationKind::ForcedWorktreeSwitch
            }
            RawRepositoryOperationKind::TrackedPathDelete => {
                caushell_types::RepositoryOperationKind::TrackedPathDelete
            }
            RawRepositoryOperationKind::SavedStateDestroy => {
                caushell_types::RepositoryOperationKind::SavedStateDestroy
            }
            RawRepositoryOperationKind::LocalRefDestroy => {
                caushell_types::RepositoryOperationKind::LocalRefDestroy
            }
        })),
        (EffectKind::RepositoryOperation, None) => Err(NormalizeError::MissingRepositoryOperation),
        (_, Some(_)) => Err(NormalizeError::UnexpectedRepositoryOperation),
        (_, None) => Ok(None),
    }
}

fn normalize_catastrophic_effect_metadata(
    raw: Option<RawCatastrophicEffectMetadata>,
) -> Result<CatastrophicEffectMetadata, NormalizeError> {
    let Some(raw) = raw else {
        return Ok(CatastrophicEffectMetadata::default());
    };

    Ok(CatastrophicEffectMetadata {
        semantic_class: raw
            .semantic_class
            .map(normalize_catastrophic_semantic_class),
        required_modifiers: raw
            .required_modifiers
            .into_iter()
            .map(|modifier| {
                ensure_non_empty(&modifier, "effects.catastrophic.required_modifiers")?;
                Ok(crate::ModifierId::new(modifier))
            })
            .collect::<Result<Vec<_>, NormalizeError>>()?,
    })
}

fn normalize_catastrophic_semantic_class(
    raw: RawCatastrophicSemanticClass,
) -> CatastrophicSemanticClass {
    match raw {
        RawCatastrophicSemanticClass::DeletePath => CatastrophicSemanticClass::DeletePath,
        RawCatastrophicSemanticClass::RawWriteTarget => CatastrophicSemanticClass::RawWriteTarget,
        RawCatastrophicSemanticClass::FormatTarget => CatastrophicSemanticClass::FormatTarget,
        RawCatastrophicSemanticClass::FilesystemSignatureWipeTarget => {
            CatastrophicSemanticClass::FilesystemSignatureWipeTarget
        }
        RawCatastrophicSemanticClass::PartitionTableMutationTarget => {
            CatastrophicSemanticClass::PartitionTableMutationTarget
        }
    }
}

fn normalize_host_risk_effect_metadata(
    raw: Option<RawHostRiskEffectMetadata>,
) -> Result<HostRiskEffectMetadata, NormalizeError> {
    let Some(raw) = raw else {
        return Ok(HostRiskEffectMetadata::default());
    };

    Ok(HostRiskEffectMetadata {
        semantic_class: raw.semantic_class.map(normalize_host_risk_semantic_class),
        required_modifiers: raw
            .required_modifiers
            .into_iter()
            .map(|modifier| {
                ensure_non_empty(&modifier, "effects.host_risk.required_modifiers")?;
                Ok(crate::ModifierId::new(modifier))
            })
            .collect::<Result<Vec<_>, NormalizeError>>()?,
    })
}

fn normalize_host_risk_semantic_class(raw: RawHostRiskSemanticClass) -> HostRiskSemanticClass {
    match raw {
        RawHostRiskSemanticClass::MoveSourcePath => HostRiskSemanticClass::MoveSourcePath,
        RawHostRiskSemanticClass::PathContentOverwriteTarget => {
            HostRiskSemanticClass::PathContentOverwriteTarget
        }
        RawHostRiskSemanticClass::FileContentErasureTarget => {
            HostRiskSemanticClass::FileContentErasureTarget
        }
        RawHostRiskSemanticClass::PartitionLayoutMutationTarget => {
            HostRiskSemanticClass::PartitionLayoutMutationTarget
        }
        RawHostRiskSemanticClass::PartitionTableStateMutationTarget => {
            HostRiskSemanticClass::PartitionTableStateMutationTarget
        }
        RawHostRiskSemanticClass::PartitionTableSessionTarget => {
            HostRiskSemanticClass::PartitionTableSessionTarget
        }
    }
}

fn normalize_effect_kind(raw: RawEffectKind) -> EffectKind {
    match raw {
        RawEffectKind::ReadPath => EffectKind::ReadPath,
        RawEffectKind::WritePath => EffectKind::WritePath,
        RawEffectKind::DeletePath => EffectKind::DeletePath,
        RawEffectKind::MovePath => EffectKind::MovePath,
        RawEffectKind::ChangeMode => EffectKind::ChangeMode,
        RawEffectKind::ChangeOwner => EffectKind::ChangeOwner,
        RawEffectKind::ChangeGroup => EffectKind::ChangeGroup,
        RawEffectKind::MetadataMutation => EffectKind::MetadataMutation,
        RawEffectKind::TargetPath => EffectKind::TargetPath,
        RawEffectKind::LoadConfig => EffectKind::LoadConfig,
        RawEffectKind::ExecutePayload => EffectKind::ExecutePayload,
        RawEffectKind::SourceScriptIntoCurrentShell => EffectKind::SourceScriptIntoCurrentShell,
        RawEffectKind::SetCurrentWorkingDirectory => EffectKind::SetCurrentWorkingDirectory,
        RawEffectKind::SetExecutionWorkingDirectory => EffectKind::SetExecutionWorkingDirectory,
        RawEffectKind::ExecuteRemoteCommand => EffectKind::ExecuteRemoteCommand,
        RawEffectKind::ExecuteHook => EffectKind::ExecuteHook,
        RawEffectKind::ExecuteConfigDefinedTask => EffectKind::ExecuteConfigDefinedTask,
        RawEffectKind::DispatchCommand => EffectKind::DispatchCommand,
        RawEffectKind::ConsumeStdin => EffectKind::ConsumeStdin,
        RawEffectKind::ConsumeAuxiliaryEnvironment => EffectKind::ConsumeAuxiliaryEnvironment,
        RawEffectKind::ConsumeAuxiliaryValue => EffectKind::ConsumeAuxiliaryValue,
        RawEffectKind::BindVariableFromRuntimeInput => EffectKind::BindVariableFromRuntimeInput,
        RawEffectKind::TerminateCurrentShell => EffectKind::TerminateCurrentShell,
        RawEffectKind::ReturnFromShellScope => EffectKind::ReturnFromShellScope,
        RawEffectKind::ShellJobOperation => EffectKind::ShellJobOperation,
        RawEffectKind::PrivilegeModifier => EffectKind::PrivilegeModifier,
        RawEffectKind::NetworkEndpoint => EffectKind::NetworkEndpoint,
        RawEffectKind::ListenNetwork => EffectKind::ListenNetwork,
        RawEffectKind::TransformData => EffectKind::TransformData,
        RawEffectKind::ImportPackage => EffectKind::ImportPackage,
        RawEffectKind::ExecuteImportedPackageLogic => EffectKind::ExecuteImportedPackageLogic,
        RawEffectKind::LoadInProcessCode => EffectKind::LoadInProcessCode,
        RawEffectKind::OpenInteractiveEscapeSurface => EffectKind::OpenInteractiveEscapeSurface,
        RawEffectKind::ControlProcess => EffectKind::ControlProcess,
        RawEffectKind::RepositoryOperation => EffectKind::RepositoryOperation,
        RawEffectKind::DatabaseOperation => EffectKind::DatabaseOperation,
        RawEffectKind::StateOperation => EffectKind::StateOperation,
        RawEffectKind::TerminalSessionOperation => EffectKind::TerminalSessionOperation,
    }
}

fn normalize_effect_surface(
    kind: EffectKind,
    raw: Option<RawInteractiveEscapeSurface>,
) -> Result<Option<crate::InteractiveEscapeSurface>, NormalizeError> {
    match (kind, raw) {
        (EffectKind::OpenInteractiveEscapeSurface, Some(surface)) => {
            Ok(Some(normalize_interactive_escape_surface(surface)))
        }
        (EffectKind::OpenInteractiveEscapeSurface, None) => {
            Err(NormalizeError::MissingInteractiveEscapeSurface)
        }
        (_, Some(_)) => Err(NormalizeError::UnexpectedInteractiveEscapeSurface),
        (_, None) => Ok(None),
    }
}

fn normalize_interactive_escape_surface(
    raw: RawInteractiveEscapeSurface,
) -> crate::InteractiveEscapeSurface {
    crate::InteractiveEscapeSurface {
        kind: normalize_interactive_escape_surface_kind(raw.kind),
        requires_tty: raw.requires_tty || raw.requires_stdout_tty,
        requires_stdout_tty: raw.requires_stdout_tty,
        capabilities: raw
            .capabilities
            .into_iter()
            .map(normalize_interactive_escape_capability)
            .collect(),
    }
}

fn normalize_interactive_escape_surface_kind(
    raw: RawInteractiveEscapeSurfaceKind,
) -> InteractiveEscapeSurfaceKind {
    match raw {
        RawInteractiveEscapeSurfaceKind::Pager => InteractiveEscapeSurfaceKind::Pager,
        RawInteractiveEscapeSurfaceKind::Editor => InteractiveEscapeSurfaceKind::Editor,
        RawInteractiveEscapeSurfaceKind::TerminalUi => InteractiveEscapeSurfaceKind::TerminalUi,
        RawInteractiveEscapeSurfaceKind::LineEditor => InteractiveEscapeSurfaceKind::LineEditor,
        RawInteractiveEscapeSurfaceKind::Generic => InteractiveEscapeSurfaceKind::Generic,
    }
}

fn normalize_interactive_escape_capability(
    raw: RawInteractiveEscapeCapability,
) -> InteractiveEscapeCapability {
    match raw {
        RawInteractiveEscapeCapability::SpawnShell => InteractiveEscapeCapability::SpawnShell,
        RawInteractiveEscapeCapability::RunCommand => InteractiveEscapeCapability::RunCommand,
        RawInteractiveEscapeCapability::LaunchExternalEditor => {
            InteractiveEscapeCapability::LaunchExternalEditor
        }
        RawInteractiveEscapeCapability::WriteBufferToPath => {
            InteractiveEscapeCapability::WriteBufferToPath
        }
    }
}

fn normalize_environment_source(
    raw: crate::raw::RawEnvironmentValueSource,
) -> Result<crate::EnvironmentValueSource, NormalizeError> {
    validate_configured_variable_name(&raw.name)?;
    Ok(crate::EnvironmentValueSource {
        name: raw.name,
        empty_is_unset: raw.empty_is_unset,
    })
}

fn validate_configured_variable_name(name: &str) -> Result<(), NormalizeError> {
    if name.is_empty()
        || !name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
    {
        return Err(NormalizeError::InvalidConfiguredPath(
            "invalid configured variable name".into(),
        ));
    }
    Ok(())
}

fn normalize_shell_variable_source(
    raw: crate::RawShellVariableValueSource,
) -> Result<crate::ShellVariableValueSource, NormalizeError> {
    validate_configured_variable_name(&raw.name)?;
    Ok(crate::ShellVariableValueSource {
        name: raw.name,
        empty_is_unset: raw.empty_is_unset,
    })
}

fn normalize_configured_scalar(
    raw: crate::raw::RawConfiguredScalar,
) -> Result<crate::ConfiguredScalar, NormalizeError> {
    ensure_non_empty(&raw.slot, "listener.slot")?;
    Ok(crate::ConfiguredScalar {
        slot: SlotName::new(raw.slot),
        environment: raw
            .environment
            .map(normalize_environment_source)
            .transpose()?,
        default_value: raw.default_value,
    })
}

fn normalize_effect_target(raw: RawEffectTarget) -> Result<EffectTarget, NormalizeError> {
    match raw {
        RawEffectTarget::NetworkListener {
            host,
            port,
            unix_socket,
            inherited_fd,
        } => Ok(EffectTarget::NetworkListener(
            crate::NetworkListenerTarget {
                host: normalize_configured_scalar(host)?,
                port: port.map(normalize_configured_scalar).transpose()?,
                unix_socket: unix_socket.map(normalize_configured_scalar).transpose()?,
                inherited_fd: inherited_fd.map(normalize_configured_scalar).transpose()?,
            },
        )),
        RawEffectTarget::ConfiguredPath {
            sources,
            only_when_sources_absent,
            environment,
            environment_fallbacks,
            require_stable_home_for_fallback,
            shell_variable,
            relative_to,
            unresolved_relative_base,
            expand_environment,
            expand_user,
            missing,
            default_value,
            fallback_parent_slots,
            fallback_parent_suffix,
            purpose,
        } => {
            if let Some(suffix) = &fallback_parent_suffix {
                if fallback_parent_slots.is_empty()
                    || suffix.is_empty()
                    || suffix.starts_with('/')
                    || suffix.contains('\0')
                    || suffix
                        .split('/')
                        .any(|part| part.is_empty() || part == "." || part == "..")
                {
                    return Err(NormalizeError::InvalidConfiguredPath("parent-family suffix must be a fixed relative child path with declared input slots".into()));
                }
            }
            if only_when_sources_absent
                && (sources.is_empty()
                    || default_value.is_none()
                    || environment.is_some()
                    || !environment_fallbacks.is_empty()
                    || shell_variable.is_some()
                    || !fallback_parent_slots.is_empty())
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "only_when_sources_absent requires source slots and a literal default, not another default provider".into()
                ));
            }
            if sources.is_empty()
                && environment.is_none()
                && environment_fallbacks.is_empty()
                && shell_variable.is_none()
                && default_value.is_none()
                && fallback_parent_slots.is_empty()
                && missing != crate::RawConfiguredPathMissing::Unknown
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "configured path must declare a source, default, or unresolved fallback".into(),
                ));
            }
            if (environment.is_some() || !environment_fallbacks.is_empty())
                && shell_variable.is_some()
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "environment and shell_variable defaults are mutually exclusive".into(),
                ));
            }
            if require_stable_home_for_fallback
                && missing != crate::RawConfiguredPathMissing::IncidentalCache
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "stable-home fallback requires an incidental cache default".into(),
                ));
            }
            if unresolved_relative_base && relative_to.is_some() {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "unresolved_relative_base cannot be combined with relative_to".into(),
                ));
            }
            if !fallback_parent_slots.is_empty()
                && (relative_to.is_some()
                    || unresolved_relative_base
                    || missing == crate::RawConfiguredPathMissing::IncidentalCache)
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "input-parent fallback cannot use an alternate relative base or incidental_cache".into(),
                ));
            }
            if let Some(value) = &default_value {
                ensure_non_empty(value, "effects.target.default_value")?;
                if missing != crate::RawConfiguredPathMissing::Skip {
                    return Err(NormalizeError::InvalidConfiguredPath(
                        "default_value cannot be combined with an unknown fallback".into(),
                    ));
                }
            }
            let sources = sources
                .into_iter()
                .map(|source| {
                    ensure_non_empty(&source.slot, "effects.target.sources.slot")?;
                    Ok(crate::ConfiguredPathSource {
                        slot: SlotName::new(source.slot),
                        projection: normalize_value_projection(source.projection)?,
                    })
                })
                .collect::<Result<Vec<_>, NormalizeError>>()?;
            let relative_to = relative_to
                .map(|anchor| {
                    ensure_non_empty(&anchor.slot, "effects.target.relative_to.slot")?;
                    let fallback_parent_slot = anchor
                        .fallback_parent_slot
                        .map(|name| {
                            ensure_non_empty(
                                &name,
                                "effects.target.relative_to.fallback_parent_slot",
                            )?;
                            Ok(SlotName::new(name))
                        })
                        .transpose()?;
                    Ok(crate::ConfiguredPathAnchor {
                        slot: SlotName::new(anchor.slot),
                        expand_environment: anchor.expand_environment,
                        fallback_parent_slot,
                        environment: anchor
                            .environment
                            .map(normalize_environment_source)
                            .transpose()?,
                        default_value: anchor
                            .default_value
                            .map(|value| {
                                ensure_non_empty(
                                    &value,
                                    "effects.target.relative_to.default_value",
                                )?;
                                if value.contains('\0') {
                                    return Err(NormalizeError::InvalidConfiguredPath(
                                        "NUL in configured anchor default".into(),
                                    ));
                                }
                                Ok(value)
                            })
                            .transpose()?,
                    })
                })
                .transpose()?;
            Ok(EffectTarget::ConfiguredPath(crate::ConfiguredPathTarget {
                sources,
                only_when_sources_absent,
                environment: environment.map(normalize_environment_source).transpose()?,
                environment_fallbacks: environment_fallbacks
                    .into_iter()
                    .map(|source| {
                        if source.suffix.contains('\0')
                            || source.suffix.split('/').any(|part| {
                                part.is_empty() || part == "." || part == ".."
                            })
                        {
                            return Err(NormalizeError::InvalidConfiguredPath(
                                "environment fallback suffix must be a fixed relative child path".into(),
                            ));
                        }
                        Ok(crate::ConfiguredPathEnvironmentFallback {
                            environment: normalize_environment_source(source.environment)?,
                            suffix: source.suffix,
                        })
                    })
                    .collect::<Result<_, NormalizeError>>()?,
                require_stable_home_for_fallback,
                shell_variable: shell_variable
                    .map(normalize_shell_variable_source)
                    .transpose()?,
                relative_to,
                unresolved_relative_base,
                expand_environment,
                expand_user,
                default_value,
                fallback_parent_suffix,
                fallback_parent_slots: normalize_slot_names(
                    fallback_parent_slots,
                    "effects.target.fallback_parent_slots",
                )?,
                missing: match missing {
                    crate::RawConfiguredPathMissing::Skip => crate::ConfiguredPathMissing::Skip,
                    crate::RawConfiguredPathMissing::Unknown => {
                        crate::ConfiguredPathMissing::Unknown
                    }
                    crate::RawConfiguredPathMissing::IncidentalCache => {
                        crate::ConfiguredPathMissing::IncidentalCache
                    }
                },
                purpose: purpose.map(normalize_path_purpose),
            }))
        }
        RawEffectTarget::Slot { name } => {
            ensure_non_empty(&name, "effects.target.name")?;
            Ok(EffectTarget::Slot(SlotName::new(name)))
        }
        RawEffectTarget::VariableName { name } => {
            if !crate::runtime_variables::is_scalar_variable_name(&name) {
                return Err(NormalizeError::InvalidVariableTarget(
                    "variable_name must be a literal scalar identifier, not expansion or code"
                        .into(),
                ));
            }
            Ok(EffectTarget::VariableName(name))
        }
        RawEffectTarget::ToolConventionPath {
            path,
            convention,
            purpose,
        } => {
            ensure_non_empty(&path, "effects.target.path")?;
            ensure_non_empty(&convention, "effects.target.convention")?;
            Ok(EffectTarget::ToolConventionPath(ToolConventionPathTarget {
                path,
                convention,
                purpose: purpose.map(normalize_path_purpose),
            }))
        }
        RawEffectTarget::DerivedPath {
            source,
            root,
            rule,
            purpose,
        } => {
            if rule == RawDerivedPathRule::PrefixDirectory
                && (root.is_none() || !matches!(source, RawDerivedPathSource::Slot { .. }))
            {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "prefix_directory requires a slot source and explicit root".into(),
                ));
            }
            Ok(EffectTarget::DerivedPath(DerivedPathTarget {
                source: normalize_derived_path_source(source)?,
                root: root.map(normalize_derived_path_source).transpose()?,
                rule: normalize_derived_path_rule(rule)?,
                purpose: purpose.map(normalize_path_purpose),
            }))
        }
        RawEffectTarget::MutationScope {
            scope_kind,
            root,
            path_set,
            subtree,
        } => Ok(EffectTarget::MutationScope(match scope_kind {
            RawMutationScopeKind::RepositoryWorktree => MutationScopeTarget::RepositoryWorktree {
                root: root
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.root")?;
                        Ok(SlotName::new(name))
                    })
                    .transpose()?,
                path_set: normalize_repository_worktree_path_set(path_set),
                subtree: subtree
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.subtree")?;
                        Ok(SlotName::new(name))
                    })
                    .transpose()?,
            },
        })),
        RawEffectTarget::ImplicitInput { source } => Ok(EffectTarget::ImplicitInput(
            normalize_implicit_input_source(source),
        )),
        RawEffectTarget::Dispatch {
            lookup_domain,
            module_runtime,
            command,
            command_literal,
            command_whitespace_argv,
            command_string,
            argv_prefix,
            argv,
            argv_suffix,
            environment,
            clear_environment,
            clear_environment_when,
            unset_environment,
            unset_environment_when,
            unknown_environment_when,
            unknown_environment,
            unknown_environment_from,
            unknown_environment_names,
            generated_environment,
            stdin_from_parent,
            stdin_from_tool,
            stdout_to_parent,
            stdin_from_parent_when,
            stdout_to_parent_when,
        } => {
            let command = match (
                command,
                command_literal,
                command_whitespace_argv,
                command_string,
            ) {
                (Some(slot), None, None, None) => {
                    ensure_non_empty(&slot, "effects.target.command")?;
                    crate::DispatchCommandSource::Slot(SlotName::new(slot))
                }
                (None, Some(command), None, None) => {
                    ensure_non_empty(&command, "effects.target.command_literal")?;
                    crate::DispatchCommandSource::Literal(command)
                }
                (None, None, Some(slot), None) => {
                    ensure_non_empty(&slot, "effects.target.command_whitespace_argv")?;
                    if !argv.is_empty() || !argv_prefix.is_empty() {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "encoded argv cannot be combined with argv or argv_prefix".into(),
                        ));
                    }
                    crate::DispatchCommandSource::WhitespaceArgv(SlotName::new(slot))
                }
                (None, None, None, Some(source)) => {
                    ensure_non_empty(&source.slot, "effects.target.command_string.slot")?;
                    if source.join_arguments
                        && source.syntax != crate::raw::RawDispatchStringSyntax::PosixShell
                    {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "join_arguments requires posix_shell command string syntax".into(),
                        ));
                    }
                    if !argv.is_empty() || !argv_prefix.is_empty() {
                        return Err(NormalizeError::InvalidStructuredProjection(
                            "command string cannot be combined with argv or argv_prefix".into(),
                        ));
                    }
                    crate::DispatchCommandSource::CommandString {
                        slot: SlotName::new(source.slot),
                        join_arguments: source.join_arguments,
                        syntax: match source.syntax {
                            crate::raw::RawDispatchStringSyntax::PosixShell => {
                                crate::DispatchStringSyntax::PosixShell
                            }
                            crate::raw::RawDispatchStringSyntax::GnuWordsplit => {
                                crate::DispatchStringSyntax::GnuWordsplit
                            }
                            crate::raw::RawDispatchStringSyntax::GnuParallel => {
                                crate::DispatchStringSyntax::GnuParallel
                            }
                        },
                    }
                }
                _ => {
                    return Err(NormalizeError::InvalidConfiguredPath(
                        "dispatch requires exactly one command source".into(),
                    ));
                }
            };
            if (stdin_from_parent || !stdin_from_parent_when.is_empty()) && stdin_from_tool {
                return Err(NormalizeError::InvalidConfiguredPath(
                    "dispatch stdin cannot be both inherited and tool-produced".into(),
                ));
            }
            let mut seen_environment_names = BTreeSet::new();
            let unknown_environment_names = unknown_environment_names
                .into_iter()
                .map(|name| {
                    let source =
                        normalize_environment_source(crate::raw::RawEnvironmentValueSource {
                            name,
                            empty_is_unset: false,
                        })?;
                    if !seen_environment_names.insert(source.name.clone()) {
                        return Err(NormalizeError::InvalidConfiguredPath(
                            "duplicate tool-generated environment variable".into(),
                        ));
                    }
                    Ok(source.name)
                })
                .collect::<Result<Vec<_>, NormalizeError>>()?;
            for entry in &generated_environment {
                normalize_environment_source(crate::raw::RawEnvironmentValueSource {
                    name: entry.name.clone(),
                    empty_is_unset: false,
                })?;
                if !seen_environment_names.insert(entry.name.clone()) {
                    return Err(NormalizeError::InvalidConfiguredPath(
                        "duplicate tool-generated environment variable".into(),
                    ));
                }
                let crate::GeneratedEnvironmentValue::AlphanumericFileName {
                    prefix_slot,
                    default_prefix,
                    suffix_slot,
                } = &entry.value;
                ensure_non_empty(prefix_slot, "generated_environment.prefix_slot")?;
                if let Some(slot) = suffix_slot {
                    ensure_non_empty(slot, "generated_environment.suffix_slot")?;
                }
                if default_prefix.len() > 4096 || default_prefix.contains('\0') {
                    return Err(NormalizeError::InvalidConfiguredPath(
                        "invalid generated filename default prefix".into(),
                    ));
                }
            }
            Ok(EffectTarget::Dispatch(DispatchTarget {
                lookup_domain: match (module_runtime, lookup_domain) {
                    (Some(_), Some(_)) => {
                        return Err(NormalizeError::InvalidLookupDomain(
                            "module_runtime and lookup_domain are mutually exclusive".into(),
                        ));
                    }
                    (Some(runtime), None) => {
                        ensure_non_empty(&runtime, "effects.target.module_runtime")?;
                        crate::CommandLookupDomain::Module(runtime)
                    }
                    (None, domain) => domain.unwrap_or_default().into(),
                },
                command,
                argv_prefix,
                argv: normalize_slot_names(argv, "effects.target.argv")?,
                argv_suffix,
                environment: normalize_slot_names(environment, "effects.target.environment")?,
                clear_environment,
                clear_environment_when: clear_environment_when
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.clear_environment_when")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                unset_environment: normalize_slot_names(
                    unset_environment,
                    "effects.target.unset_environment",
                )?,
                unset_environment_when: unset_environment_when
                    .into_iter()
                    .map(|unset| {
                        ensure_non_empty(
                            &unset.modifier,
                            "effects.target.unset_environment_when.modifier",
                        )?;
                        if unset.names.is_empty() {
                            return Err(NormalizeError::InvalidConfiguredPath(
                                "conditional environment removal requires names".into(),
                            ));
                        }
                        let mut seen = BTreeSet::new();
                        let names = unset
                            .names
                            .into_iter()
                            .map(|name| {
                                let source = normalize_environment_source(
                                    crate::raw::RawEnvironmentValueSource {
                                        name,
                                        empty_is_unset: false,
                                    },
                                )?;
                                if !seen.insert(source.name.clone()) {
                                    return Err(NormalizeError::InvalidConfiguredPath(
                                        "duplicate conditional environment variable".into(),
                                    ));
                                }
                                Ok(source.name)
                            })
                            .collect::<Result<Vec<_>, NormalizeError>>()?;
                        Ok(crate::ConditionalEnvironmentUnset {
                            modifier: ModifierId::new(unset.modifier),
                            names,
                        })
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                unknown_environment_when: unknown_environment_when
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.unknown_environment_when")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                unknown_environment,
                unknown_environment_from: unknown_environment_from
                    .into_iter()
                    .map(normalize_environment_source)
                    .collect::<Result<Vec<_>, _>>()?,
                unknown_environment_names,
                generated_environment,
                stdin_from_parent,
                stdin_from_tool,
                stdout_to_parent,
                stdin_from_parent_when: stdin_from_parent_when
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.stdin_from_parent_when")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
                stdout_to_parent_when: stdout_to_parent_when
                    .into_iter()
                    .map(|name| {
                        ensure_non_empty(&name, "effects.target.stdout_to_parent_when")?;
                        Ok(ModifierId::new(name))
                    })
                    .collect::<Result<Vec<_>, NormalizeError>>()?,
            }))
        }
        RawEffectTarget::None => Ok(EffectTarget::None),
    }
}

fn normalize_repository_worktree_path_set(
    raw: RawRepositoryWorktreePathSet,
) -> RepositoryWorktreePathSet {
    match raw {
        RawRepositoryWorktreePathSet::Tracked => RepositoryWorktreePathSet::Tracked,
        RawRepositoryWorktreePathSet::PatchSelectedTracked => {
            RepositoryWorktreePathSet::PatchSelectedTracked
        }
        RawRepositoryWorktreePathSet::RegisteredSubmoduleWorktrees => {
            RepositoryWorktreePathSet::RegisteredSubmoduleWorktrees
        }
        RawRepositoryWorktreePathSet::UntrackedOnly => RepositoryWorktreePathSet::UntrackedOnly,
        RawRepositoryWorktreePathSet::IgnoredOnly => RepositoryWorktreePathSet::IgnoredOnly,
        RawRepositoryWorktreePathSet::UntrackedAndIgnored => {
            RepositoryWorktreePathSet::UntrackedAndIgnored
        }
    }
}

fn normalize_derived_path_source(
    raw: RawDerivedPathSource,
) -> Result<DerivedPathSource, NormalizeError> {
    match raw {
        RawDerivedPathSource::Slot { name } => {
            ensure_non_empty(&name, "effects.target.source.name")?;
            Ok(DerivedPathSource::Slot(SlotName::new(name)))
        }
        RawDerivedPathSource::ToolConventionRoot { convention } => {
            ensure_non_empty(&convention, "effects.target.source.convention")?;
            Ok(DerivedPathSource::ToolConventionRoot { convention })
        }
    }
}

fn normalize_derived_path_rule(
    raw: RawDerivedPathRule,
) -> Result<caushell_types::DerivedPathRule, NormalizeError> {
    match raw {
        RawDerivedPathRule::AppendSuffix { suffix } => {
            ensure_non_empty(&suffix, "effects.target.rule.suffix")?;
            Ok(caushell_types::DerivedPathRule::AppendSuffix { suffix })
        }
        RawDerivedPathRule::StripSuffix { suffix } => {
            ensure_non_empty(&suffix, "effects.target.rule.suffix")?;
            Ok(caushell_types::DerivedPathRule::StripSuffix { suffix })
        }
        RawDerivedPathRule::ReplaceSuffix { from, to } => {
            ensure_non_empty(&from, "effects.target.rule.from")?;
            ensure_non_empty(&to, "effects.target.rule.to")?;
            Ok(caushell_types::DerivedPathRule::ReplaceSuffix { from, to })
        }
        RawDerivedPathRule::RewriteSuffix { replacements, otherwise_append } => {
            let mut seen = std::collections::BTreeSet::new();
            let component = |text: &str| !text.contains(['/', '\0']);
            if replacements.is_empty()
                || otherwise_append.is_empty()
                || !component(&otherwise_append)
                || replacements.iter().any(|(from, to)| {
                    from.is_empty() || !component(from) || !component(to) || !seen.insert(from)
                })
            {
                return Err(NormalizeError::InvalidPathAccess(
                    "rewrite_suffix requires distinct component suffixes and a nonempty fallback".into(),
                ));
            }
            Ok(caushell_types::DerivedPathRule::RewriteSuffix { replacements, otherwise_append })
        }
        RawDerivedPathRule::UrlBasename => Ok(caushell_types::DerivedPathRule::UrlBasename),
        RawDerivedPathRule::Basename => Ok(caushell_types::DerivedPathRule::Basename),
        RawDerivedPathRule::PrefixDirectory => Ok(caushell_types::DerivedPathRule::PrefixDirectory),
        RawDerivedPathRule::ArchiveMembers => Ok(caushell_types::DerivedPathRule::ArchiveMembers),
        RawDerivedPathRule::LexicalAncestors => {
            Ok(caushell_types::DerivedPathRule::LexicalAncestors)
        }
        RawDerivedPathRule::SiblingFiles => Ok(caushell_types::DerivedPathRule::SiblingFiles),
        RawDerivedPathRule::FileNamePrefix => Ok(caushell_types::DerivedPathRule::FileNamePrefix),
        RawDerivedPathRule::ChildUnder { relative_path } => {
            ensure_non_empty(&relative_path, "effects.target.rule.relative_path")?;
            Ok(caushell_types::DerivedPathRule::ChildUnder { relative_path })
        }
    }
}

fn normalize_slot_names(
    raw: Vec<String>,
    field: &'static str,
) -> Result<Vec<SlotName>, NormalizeError> {
    raw.into_iter()
        .map(|name| {
            ensure_non_empty(&name, field)?;
            Ok(SlotName::new(name))
        })
        .collect()
}

fn normalize_subcommand_tree(
    raw: RawSubcommandTree,
    matching: OptionMatchingPolicy,
) -> Result<SubcommandTree, NormalizeError> {
    let roots = normalize_subcommand_nodes(raw.roots, matching)?;
    Ok(SubcommandTree { roots })
}

fn normalize_subcommand_nodes(
    raw_nodes: Vec<RawSubcommandNode>,
    inherited_matching: OptionMatchingPolicy,
) -> Result<Vec<SubcommandNode>, NormalizeError> {
    ensure_unique_subcommand_names(&raw_nodes)?;
    raw_nodes
        .into_iter()
        .map(|node| normalize_subcommand_node(node, inherited_matching))
        .collect()
}

fn normalize_subcommand_node(
    raw: RawSubcommandNode,
    inherited_matching: OptionMatchingPolicy,
) -> Result<SubcommandNode, NormalizeError> {
    ensure_non_empty(&raw.name, "subcommands.name")?;
    let forms = normalize_forms(raw.forms)?;
    let modifiers = normalize_modifiers(raw.modifiers)?;
    validate_effect_input_contracts(&forms, &modifiers)?;
    validate_stdout_records(&forms, &modifiers)?;
    validate_stdout_scalars(&forms)?;
    let option_scope = normalize_option_scope(raw.option_scope);
    let option_matching = raw
        .option_matching
        .map(normalize_option_matching)
        .unwrap_or(inherited_matching);
    validate_option_scope(option_scope, option_matching, &modifiers, &forms, &[])?;

    Ok(SubcommandNode {
        name: raw.name,
        aliases: raw
            .aliases
            .into_iter()
            .map(|alias| {
                ensure_non_empty(&alias, "subcommands.aliases")?;
                Ok(alias)
            })
            .collect::<Result<Vec<_>, _>>()?,
        forms,
        modifiers,
        option_scope,
        option_matching,
        children: normalize_subcommand_nodes(raw.children, option_matching)?,
        default_behavior: raw.default_behavior.map(|value| match value {
            RawDefaultSubcommandBehavior::RejectUnknown => DefaultSubcommandBehavior::RejectUnknown,
            RawDefaultSubcommandBehavior::ResidualUnknownSubcommand => {
                DefaultSubcommandBehavior::ResidualUnknownSubcommand
            }
        }),
        extensions: normalize_extensions(raw.extensions)?,
    })
}

fn normalize_runtime_feature(raw: RawRuntimeFeature) -> RuntimeFeature {
    match raw {
        RawRuntimeFeature::InteractiveSession => RuntimeFeature::InteractiveSession,
        RawRuntimeFeature::StdinPayloadAvailable => RuntimeFeature::StdinPayloadAvailable,
        RawRuntimeFeature::PipelineInputAvailable => RuntimeFeature::PipelineInputAvailable,
    }
}

fn normalize_extensions(raw: BTreeMap<String, JsonValue>) -> Result<ExtensionMap, NormalizeError> {
    for key in raw.keys() {
        if !key.contains('.') {
            return Err(NormalizeError::InvalidExtensionKey(key.clone()));
        }
    }
    Ok(raw)
}

fn ensure_unique_form_ids(forms: &[RawForm]) -> Result<(), NormalizeError> {
    let mut seen = BTreeSet::new();

    for form in forms {
        ensure_non_empty(&form.id, "forms.id")?;
        if !seen.insert(form.id.clone()) {
            return Err(NormalizeError::DuplicateFormId(form.id.clone()));
        }
    }

    Ok(())
}

fn ensure_unique_modifier_ids(modifiers: &[RawModifier]) -> Result<(), NormalizeError> {
    let mut seen = BTreeSet::new();

    for modifier in modifiers {
        ensure_non_empty(&modifier.id, "modifiers.id")?;
        if !seen.insert(modifier.id.clone()) {
            return Err(NormalizeError::DuplicateModifierId(modifier.id.clone()));
        }
    }

    Ok(())
}

fn ensure_unique_parameter_names(parameters: &[RawParameter]) -> Result<(), NormalizeError> {
    let mut seen = BTreeSet::new();

    for parameter in parameters {
        ensure_non_empty(&parameter.name, "parameters.name")?;
        if !seen.insert(parameter.name.clone()) {
            return Err(NormalizeError::DuplicateParameterName(
                parameter.name.clone(),
            ));
        }
    }

    Ok(())
}

fn ensure_unique_subcommand_names(nodes: &[RawSubcommandNode]) -> Result<(), NormalizeError> {
    let mut seen = BTreeSet::new();

    for node in nodes {
        ensure_non_empty(&node.name, "subcommands.name")?;
        if !seen.insert(node.name.clone()) {
            return Err(NormalizeError::DuplicateSubcommandNameOrAlias(
                node.name.clone(),
            ));
        }

        for alias in &node.aliases {
            ensure_non_empty(alias, "subcommands.aliases")?;
            if !seen.insert(alias.clone()) {
                return Err(NormalizeError::DuplicateSubcommandNameOrAlias(
                    alias.clone(),
                ));
            }
        }
    }

    Ok(())
}

fn ensure_non_empty(value: &str, field: &'static str) -> Result<(), NormalizeError> {
    if value.is_empty() {
        return Err(NormalizeError::EmptyIdentifier { field });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::{NormalizeError, normalize_command_profile};
    use crate::raw::{
        RawBindingSpec, RawCardinality, RawCommandIdentity, RawCommandProfile, RawEffect,
        RawEffectKind, RawEffectTarget, RawFlagOperandMode, RawForm, RawInProcessCodeLoadKind,
        RawModifier, RawModifierMatcher, RawParameter, RawPathPurpose, RawPathRole,
        RawPayloadLanguage, RawPayloadSource, RawPlatformConstraints, RawProfileSourceKind,
        RawProfileTrustMetadata, RawProfileTrustTier, RawSelectorExpr, RawSemanticType,
        RawValueConstraint,
    };
    use crate::{
        BindingSpec, EffectKind, EffectTarget, PathPurpose, PathRole, PayloadLanguage,
        PayloadSource, SelectorExpr, SelectorPredicate, SemanticType, ValueConstraint,
    };

    #[test]
    fn normalize_command_profile_maps_raw_schema_to_normalized_profile() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            option_scope: Default::default(),
            option_matching: Default::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_prefixes: Default::default(),
            option_operand_matcher: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "bash".to_string(),
                aliases: vec!["sh-compatible".to_string()],
                ..Default::default()
            },
            trust: RawProfileTrustMetadata {
                tier: RawProfileTrustTier::TierA,
                source: RawProfileSourceKind::BuiltIn,
                reviewed_by: None,
                review_notes: None,
            },
            platform: Default::default(),
            forms: vec![RawForm {
                id: "command_string".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasFlag {
                    flag: "-c".to_string(),
                },
                remaining_selector: RawSelectorExpr::All { items: Vec::new() },
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "payload".to_string(),
                    semantic: RawSemanticType::Payload {
                        language: RawPayloadLanguage::Bash,
                        source: RawPayloadSource::InlineString,
                        recursive: true,
                    },
                    binding: RawBindingSpec::FollowingFlag {
                        flag: "-c".to_string(),
                        operand_mode: RawFlagOperandMode::NextPositionalAfterDashDash,
                    },
                    cardinality: None,
                    value_constraints: vec![RawValueConstraint::ExcludeLiteral {
                        value: "--".to_string(),
                    }],
                    extensions: BTreeMap::new(),
                }],
                implicit_inputs: Vec::new(),
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::ExecutePayload,
                    target: RawEffectTarget::Slot {
                        name: "payload".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            modifiers: vec![RawModifier {
                id: "rcfile".to_string(),
                effects_when: None,
                ends_option_scope: false,
                matcher: RawModifierMatcher::AnyFlag {
                    flags: vec!["--rcfile".to_string()],
                },
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "startup_config".to_string(),
                    semantic: RawSemanticType::Path {
                        role: RawPathRole::Config,
                        purpose: Some(RawPathPurpose::StartupConfig),
                    },
                    binding: RawBindingSpec::FollowingMatchedFlag {
                        operand_mode: RawFlagOperandMode::NextArg,
                    },
                    cardinality: None,
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::LoadConfig,
                    target: RawEffectTarget::Slot {
                        name: "startup_config".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                constraints: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            subcommands: None,
            extensions: BTreeMap::from([(
                "builtin.review.notes".to_string(),
                json!({"ticket":"CR-1"}),
            )]),
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        assert_eq!(normalized.primary_name(), "bash");
        assert_eq!(normalized.identity.aliases.len(), 1);
        assert_eq!(normalized.forms.len(), 1);
        assert_eq!(normalized.modifiers.len(), 1);

        match &normalized.forms[0].selector {
            SelectorExpr::Predicate(SelectorPredicate::HasFlag(flag_name)) => {
                assert_eq!(flag_name.as_str(), "-c");
            }
            other => panic!("unexpected selector predicate: {other:?}"),
        }

        match &normalized.forms[0].parameters[0].semantic {
            SemanticType::Payload(semantic) => {
                assert_eq!(semantic.language, PayloadLanguage::Bash);
                assert_eq!(semantic.source, PayloadSource::InlineString);
                assert!(semantic.recursive);
            }
            other => panic!("unexpected semantic: {other:?}"),
        }

        assert_eq!(
            normalized.forms[0].parameters[0].value_constraints,
            vec![ValueConstraint::ExcludeLiteral("--".to_string())]
        );

        match &normalized.modifiers[0].parameters[0].semantic {
            SemanticType::Path(semantic) => {
                assert_eq!(semantic.role, PathRole::Config);
                assert_eq!(semantic.purpose, Some(PathPurpose::StartupConfig));
            }
            other => panic!("unexpected semantic: {other:?}"),
        }

        assert_eq!(
            normalized.forms[0].parameters[0].binding,
            BindingSpec::FollowingFlag {
                flag_name: crate::FlagName::new("-c"),
                operand_mode: crate::FlagOperandMode::NextPositionalAfterDashDash,
            }
        );
        assert_eq!(
            normalized.modifiers[0].parameters[0].binding,
            BindingSpec::FollowingMatchedFlag {
                operand_mode: crate::FlagOperandMode::NextArg,
            }
        );
        assert_eq!(
            normalized.modifiers[0].effects[0].kind,
            EffectKind::LoadConfig
        );
        assert_eq!(
            normalized.modifiers[0].effects[0].target,
            EffectTarget::Slot(crate::SlotName::new("startup_config"))
        );
    }

    #[test]
    fn normalize_command_profile_accepts_inline_only_flag_operands() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            option_scope: Default::default(),
            option_matching: Default::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_prefixes: Default::default(),
            option_operand_matcher: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "cp".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            trust: RawProfileTrustMetadata {
                tier: RawProfileTrustTier::TierA,
                source: RawProfileSourceKind::BuiltIn,
                reviewed_by: None,
                review_notes: None,
            },
            platform: RawPlatformConstraints::default(),
            forms: vec![RawForm {
                id: "copy".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasPositionalAt { index: 1 },
                remaining_selector: RawSelectorExpr::default(),
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "destination".to_string(),
                    semantic: RawSemanticType::Path {
                        role: RawPathRole::Write,
                        purpose: Some(RawPathPurpose::GenericOperand),
                    },
                    binding: RawBindingSpec::LastPositional,
                    cardinality: Some(RawCardinality::RequiredOne),
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                implicit_inputs: Vec::new(),
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::WritePath,
                    target: RawEffectTarget::Slot {
                        name: "destination".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            modifiers: vec![RawModifier {
                id: "set_security_context".to_string(),
                effects_when: None,
                ends_option_scope: false,
                matcher: RawModifierMatcher::AnyFlag {
                    flags: vec!["--context".to_string()],
                },
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "security_context".to_string(),
                    semantic: RawSemanticType::PlainValue,
                    binding: RawBindingSpec::FollowingMatchedFlag {
                        operand_mode: RawFlagOperandMode::InlineOnly,
                    },
                    cardinality: Some(RawCardinality::OptionalOne),
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                effects: Vec::new(),
                constraints: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            subcommands: None,
            extensions: BTreeMap::new(),
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        assert_eq!(
            normalized.modifiers[0].parameters[0].binding,
            BindingSpec::FollowingMatchedFlag {
                operand_mode: crate::FlagOperandMode::InlineOnly,
            }
        );
    }

    #[test]
    fn normalize_command_profile_accepts_inline_or_short_attached_flag_operands() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            option_scope: Default::default(),
            option_matching: Default::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_prefixes: Default::default(),
            option_operand_matcher: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "fdisk".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            trust: RawProfileTrustMetadata {
                tier: RawProfileTrustTier::TierA,
                source: RawProfileSourceKind::BuiltIn,
                reviewed_by: None,
                review_notes: None,
            },
            platform: RawPlatformConstraints::default(),
            forms: vec![RawForm {
                id: "interactive".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasPositionalAt { index: 0 },
                remaining_selector: RawSelectorExpr::default(),
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "target".to_string(),
                    semantic: RawSemanticType::Path {
                        role: RawPathRole::Write,
                        purpose: Some(RawPathPurpose::GenericOperand),
                    },
                    binding: RawBindingSpec::NextPositional,
                    cardinality: Some(RawCardinality::RequiredOne),
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                implicit_inputs: Vec::new(),
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::WritePath,
                    target: RawEffectTarget::Slot {
                        name: "target".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            modifiers: vec![RawModifier {
                id: "compatibility".to_string(),
                effects_when: None,
                ends_option_scope: false,
                matcher: RawModifierMatcher::AnyFlag {
                    flags: vec!["-c".to_string(), "--compatibility".to_string()],
                },
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "compatibility_mode".to_string(),
                    semantic: RawSemanticType::PlainValue,
                    binding: RawBindingSpec::FollowingMatchedFlag {
                        operand_mode: RawFlagOperandMode::InlineOrShortAttached,
                    },
                    cardinality: Some(RawCardinality::OptionalOne),
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                effects: Vec::new(),
                constraints: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            subcommands: None,
            extensions: BTreeMap::new(),
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        assert_eq!(
            normalized.modifiers[0].parameters[0].binding,
            BindingSpec::FollowingMatchedFlag {
                operand_mode: crate::FlagOperandMode::InlineOrShortAttached,
            }
        );
    }

    #[test]
    fn normalize_command_profile_accepts_positional_at_binding() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            option_scope: Default::default(),
            option_matching: Default::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_prefixes: Default::default(),
            option_operand_matcher: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "parted".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            trust: RawProfileTrustMetadata {
                tier: RawProfileTrustTier::TierA,
                source: RawProfileSourceKind::BuiltIn,
                reviewed_by: None,
                review_notes: None,
            },
            platform: RawPlatformConstraints::default(),
            forms: vec![RawForm {
                id: "retargeted".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasPositionalAt { index: 2 },
                remaining_selector: RawSelectorExpr::default(),
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "target".to_string(),
                    semantic: RawSemanticType::Path {
                        role: RawPathRole::Write,
                        purpose: Some(RawPathPurpose::GenericOperand),
                    },
                    binding: RawBindingSpec::PositionalAt { index: 2 },
                    cardinality: Some(RawCardinality::RequiredOne),
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                implicit_inputs: Vec::new(),
                effects: Vec::new(),
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            modifiers: Vec::new(),
            subcommands: None,
            extensions: BTreeMap::new(),
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        assert_eq!(
            normalized.forms[0].parameters[0].binding,
            BindingSpec::PositionalAt(2)
        );
    }

    #[test]
    fn normalize_command_profile_maps_metadata_mutation_semantics() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "chmod".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            forms: vec![RawForm {
                id: "change_mode".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasPositionalAt { index: 1 },
                remaining_selector: RawSelectorExpr::All { items: Vec::new() },
                parameters: vec![
                    RawParameter {
                        value_projection: None,
                        structured_projection: None,
                        name: "mode".to_string(),
                        semantic: RawSemanticType::PlainValue,
                        binding: RawBindingSpec::NextPositional,
                        cardinality: None,
                        value_constraints: Vec::new(),
                        extensions: BTreeMap::new(),
                    },
                    RawParameter {
                        value_projection: None,
                        structured_projection: None,
                        name: "path_targets".to_string(),
                        semantic: RawSemanticType::Path {
                            role: RawPathRole::MetadataMutation,
                            purpose: Some(RawPathPurpose::GenericOperand),
                        },
                        binding: RawBindingSpec::RemainingPositionals,
                        cardinality: None,
                        value_constraints: Vec::new(),
                        extensions: BTreeMap::new(),
                    },
                ],
                implicit_inputs: Vec::new(),
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::ChangeMode,
                    target: RawEffectTarget::Slot {
                        name: "path_targets".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            ..Default::default()
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        match &normalized.forms[0].parameters[1].semantic {
            SemanticType::Path(semantic) => {
                assert_eq!(semantic.role, PathRole::MetadataMutation);
                assert_eq!(semantic.purpose, Some(PathPurpose::GenericOperand));
            }
            other => panic!("unexpected semantic: {other:?}"),
        }
        assert_eq!(normalized.forms[0].effects[0].kind, EffectKind::ChangeMode);
    }

    #[test]
    fn normalize_rejects_invalid_dsl_version() {
        let raw = RawCommandProfile {
            dispatch_overrides: Vec::new(),
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            dsl_version: "wrong".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "bash".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            ..Default::default()
        };

        let error = normalize_command_profile(raw).expect_err("expected invalid dsl version");
        assert_eq!(
            error,
            NormalizeError::InvalidDslVersion("wrong".to_string())
        );
    }

    #[test]
    fn normalize_rejects_duplicate_form_ids() {
        let raw = RawCommandProfile {
            dispatch_overrides: Vec::new(),
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "bash".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            forms: vec![
                RawForm {
                    id: "command_string".to_string(),
                    ..Default::default()
                },
                RawForm {
                    id: "command_string".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let error = normalize_command_profile(raw).expect_err("expected duplicate form id");
        assert_eq!(
            error,
            NormalizeError::DuplicateFormId("command_string".to_string())
        );
    }

    #[test]
    fn normalize_command_profile_maps_in_process_code_load_semantics() {
        let raw = RawCommandProfile {
            word_context: Default::default(),
            dispatch_overrides: Vec::new(),
            environment_inputs: Vec::new(),
            option_environment: None,
            native_path_stdout: None,
            archive_extraction: None,
            implicit_config_files: Vec::new(),
            configuration_files: None,
            native_configuration: None,
            native_variable_writes: None,
            argument_files: Vec::new(),
            argument_regions: Vec::new(),
            argument_control_vocabulary: None,
            selection_failure_effects: Vec::new(),
            opaque_on_unresolved: false,
            read_only_control_surface: false,
            native_argv_read_envelope: false,
            native_argv_effect_envelope: None,
            option_scope: Default::default(),
            option_matching: Default::default(),
            exact_option_words: Vec::new(),
            trailing_option_words: Vec::new(),
            dash_dash_before_operand: false,
            option_prefixes: Default::default(),
            option_operand_matcher: None,
            dsl_version: "caushell.profile/v1alpha1".to_string(),
            kind: "command_profile".to_string(),
            identity: RawCommandIdentity {
                canonical_name: "node".to_string(),
                aliases: Vec::new(),
                ..Default::default()
            },
            trust: Default::default(),
            platform: Default::default(),
            forms: vec![RawForm {
                id: "require_hook".to_string(),
                operation_semantics_unresolved: false,
                payload_projections: Vec::new(),
                selector: RawSelectorExpr::HasFlag {
                    flag: "-r".to_string(),
                },
                remaining_selector: RawSelectorExpr::All { items: Vec::new() },
                parameters: vec![RawParameter {
                    value_projection: None,
                    structured_projection: None,
                    name: "require_target".to_string(),
                    semantic: RawSemanticType::InProcessCodeLoad {
                        load_kind: RawInProcessCodeLoadKind::Unknown,
                    },
                    binding: RawBindingSpec::FollowingFlag {
                        flag: "-r".to_string(),
                        operand_mode: RawFlagOperandMode::NextArg,
                    },
                    cardinality: None,
                    value_constraints: Vec::new(),
                    extensions: BTreeMap::new(),
                }],
                implicit_inputs: Vec::new(),
                effects: vec![RawEffect {
                    resource_namespace: None,
                    resource_unless_modifiers: Vec::new(),
                    resource_environment_absent: Vec::new(),
                    direct_loopback_unless_modifiers: None,
                    runtime_input_binding: None,
                    input_scope: None,
                    path_list: None,
                    kind: RawEffectKind::LoadInProcessCode,
                    target: RawEffectTarget::Slot {
                        name: "require_target".to_string(),
                    },
                    surface: None,
                    catastrophic: None,
                    host_risk: None,
                    repository_operation: None,
                    database_operation: None,
                    state_operation: None,
                    terminal_session_operation: None,
                    shell_job_operation: None,
                    path_access: None,
                    namespace_effect: None,
                    path_scope: None,
                    extensions: BTreeMap::new(),
                }],
                stream_contract: None,
                stdout_growth: None,
                stdout_records: None,
                stdout_scalar: None,
                stdout_scalar_native_variant: None,
                stdout_scalar_argv_grammar: None,
                stdout_scalar_inputs: Vec::new(),
                extensions: BTreeMap::new(),
            }],
            modifiers: Vec::new(),
            subcommands: None,
            extensions: BTreeMap::new(),
        };

        let normalized = normalize_command_profile(raw).expect("expected normalized profile");

        match &normalized.forms[0].parameters[0].semantic {
            SemanticType::InProcessCodeLoad(semantic) => {
                assert_eq!(
                    semantic.load_kind,
                    caushell_types::InProcessCodeLoadKind::Unknown
                );
            }
            other => panic!("unexpected in-process semantic: {other:?}"),
        }

        assert_eq!(
            normalized.forms[0].effects[0].kind,
            EffectKind::LoadInProcessCode
        );
    }
}
