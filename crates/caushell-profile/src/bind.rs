use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;

use crate::{
    ArgumentBindingSource, BindingSpec, BoundImplicitInput, BoundInvocation, BoundParameter,
    BoundValue, CommandProfile, DefaultSubcommandBehavior, Effect, EffectTarget, FlagName,
    FlagOperandMode, Form, FormId, ImplicitInputSource, Modifier, ModifierMatcher,
    OptionMatchingPolicy, Parameter, PositionalBindingSource, ProjectedArgKind,
    ProjectedInvocation, Residual, ResidualKind, ResidualSurface, RuntimeFeature, SelectorExpr,
    SelectorPredicate, SemanticType, StructuredValueContext, SubcommandNode, SubcommandTree,
    ValueConstraint, ValueMatcher, parse_owner_group_spec,
};

pub(crate) const ARGUMENT_REGION_OWNERSHIP_GAP: &str =
    "argument region ownership is unresolved; known child effects are partial";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvocationShape {
    pub syntax_tokens: BTreeSet<(String, String)>,
    pub option_matching: OptionMatchingPolicy,
    /// Profile context for public shape-only selection; scoped invocations
    /// already contain decoded canonical flags and need no copy of this list.
    pub exact_option_words: Vec<FlagName>,
    pub flags: Vec<FlagName>,
    pub matched_modifiers: Vec<crate::ModifierId>,
    pub matched_modifier_parameters: Vec<MatchedModifierParameter>,
    pub positional_args: Vec<String>,
    /// Some only when each positional source has one proven native field.
    /// Unknown-width words must not select an apparently harmless short call.
    pub exact_positional_count: Option<usize>,
    /// Count of native argv entries before removing flags and their values.
    pub exact_argument_count: Option<usize>,
    pub positional_args_before_dashdash: Vec<String>,
    // Native text templates are not their empty diagnostic spelling. Keep
    // their bounds separate from exact values used by legacy shape callers.
    #[doc(hidden)]
    pub positional_templates: BTreeMap<usize, crate::ArgumentStructure>,
    #[doc(hidden)]
    pub argument_templates: BTreeMap<usize, crate::ArgumentStructure>,
    #[doc(hidden)]
    pub template_modifier_parameters: BTreeSet<(crate::ModifierId, crate::SlotName)>,
    /// Only original tool argv positions explicitly requested by selectors.
    /// Missing/unknown values are not populated; no full argv copy is made.
    pub argument_values: BTreeMap<usize, String>,
    pub has_dashdash: bool,
    /// The ownership scan found no option or terminator after the first operand.
    pub options_before_positionals: bool,
    /// An owned argv scan placed all positional fields in one contiguous run.
    pub contiguous_positionals: bool,
    pub subcommand_path: Vec<String>,
    pub stdin_payload_available: bool,
    pub interactive_session: bool,
    ordinary_native_lookup: bool,
}

impl InvocationShape {
    pub fn new() -> Self {
        Self {
            exact_positional_count: Some(0),
            ..Self::default()
        }
    }

    pub(crate) fn observe_positional_width(&mut self, arg: &crate::ProjectedArg) {
        if let Some(shape) = arg.pathname_alternatives() {
            self.positional_templates.insert(self.positional_args.len(), shape);
            self.exact_positional_count = None;
            return;
        }
        if let Some(count) = self.exact_positional_count {
            self.exact_positional_count = (arg.runtime_data && arg.implicit_input_source.is_none()
                || crate::argument_structure(arg).fields == crate::ArgumentFieldCount::ExactlyOne)
                .then_some(count + 1);
        }
    }

    pub fn with_flag(mut self, flag_name: &str) -> Self {
        self.flags.push(FlagName::new(flag_name));
        self
    }

    pub fn with_modifier(mut self, modifier_id: &str) -> Self {
        self.matched_modifiers
            .push(crate::ModifierId::new(modifier_id));
        self
    }

    pub fn with_positional_arg(mut self, value: impl Into<String>) -> Self {
        self.exact_positional_count = self.exact_positional_count.map(|count| count + 1);
        let value = value.into();
        self.positional_args.push(value.clone());
        self.positional_args_before_dashdash.push(value);
        self
    }

    pub fn with_subcommand_path(mut self, path: Vec<String>) -> Self {
        self.subcommand_path = path;
        self
    }

    /// Supply an already known semantic argv value for direct shape selection.
    pub fn with_argument_at(mut self, index: usize, value: impl Into<String>) -> Self {
        self.argument_values.insert(index, value.into());
        self
    }

    pub fn with_stdin_payload_available(mut self) -> Self {
        self.stdin_payload_available = true;
        self
    }

    pub fn with_interactive_session(mut self) -> Self {
        self.interactive_session = true;
        self
    }

    pub fn has_flag(&self, flag_name: &str) -> bool {
        self.flags
            .iter()
            .any(|candidate| self.flag_matches(candidate, flag_name))
    }

    fn flag_matches(&self, candidate: &FlagName, flag_name: &str) -> bool {
        if self.exact_option_words.contains(candidate) {
            candidate.as_str() == flag_name
        } else {
            flag_token_matches_name(candidate.as_str(), flag_name, self.option_matching)
        }
    }

    pub fn flag_count(&self, flag_name: &str) -> usize {
        self.flags
            .iter()
            .filter(|candidate| self.flag_matches(candidate, flag_name))
            .count()
    }

    pub fn has_modifier(&self, modifier_id: &str) -> bool {
        self.matched_modifiers
            .iter()
            .any(|candidate| candidate.as_str() == modifier_id)
    }

    pub fn has_positional_at(&self, index: usize) -> bool {
        self.positional_args.get(index).is_some()
    }

    pub fn has_modifier_parameter_matching(
        &self,
        modifier_id: &str,
        parameter_name: &str,
        matcher: &ValueMatcher,
        last: bool,
    ) -> bool {
        let mut parameters = self.matched_modifier_parameters.iter().filter(|parameter| {
            parameter.modifier_id.as_str() == modifier_id
                && parameter.parameter_name.as_str() == parameter_name
        });
        let matches = |parameter: &MatchedModifierParameter| {
            argument_matches_value_matcher(parameter.value.as_str(), matcher)
        };
        if last {
            parameters.next_back().is_some_and(matches)
        } else {
            parameters.any(matches)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedModifierParameter {
    pub modifier_id: crate::ModifierId,
    pub parameter_name: crate::SlotName,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgumentScope {
    pub start_index: usize,
    pub end_index: usize,
}

impl ArgumentScope {
    pub fn new(start_index: usize, end_index: usize) -> Self {
        Self {
            start_index,
            end_index,
        }
    }

    pub fn for_invocation(projection: &ProjectedInvocation) -> Self {
        Self::new(0, projection.args.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedModifier<'a> {
    pub option_matching: OptionMatchingPolicy,
    pub modifier: &'a Modifier,
    pub scope: ArgumentScope,
    /// When option ownership is explicit, operand tokens must not be
    /// reconsidered as options by a different modifier.
    pub option_flag_indices: Option<Vec<usize>>,
    /// Exact owned spellings are local to this modifier's scope, including
    /// root modifiers when a different subcommand scope is currently bound.
    pub option_flag_occurrences: Option<Vec<(usize, FlagName)>>,
}

impl std::ops::Deref for SelectedModifier<'_> {
    type Target = Modifier;

    fn deref(&self) -> &Self::Target {
        self.modifier
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationSelection<'a> {
    pub option_matching: OptionMatchingPolicy,
    pub form: &'a Form,
    pub form_scope: ArgumentScope,
    pub modifiers: Vec<SelectedModifier<'a>>,
    pub subcommand_path: Vec<String>,
    pub residuals: Vec<Residual>,
    pub option_scope: Option<crate::ScopedOptions>,
    pub option_terminators: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagTokenMatch<'a> {
    Exact,
    ClusterMember,
    LongInlineOperand(&'a str),
    ShortAttachedOperand(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    UncertainShellState {
        command_name: String,
        reason: String,
    },
    UnresolvedAliasExpansion {
        command_name: String,
        reason: String,
    },
    IndeterminateDispatch {
        command_name: String,
        reason: String,
    },
    UncertainFunctionBinding {
        command_name: String,
        reason: String,
    },
    NoFormMatched {
        command_name: String,
    },
    MultipleFormsMatched {
        command_name: String,
        form_ids: Vec<String>,
    },
    UnknownSubcommand {
        command_name: String,
        attempted_path: Vec<String>,
    },
    UnsupportedProfileFeature {
        command_name: String,
        reason: String,
    },
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UncertainShellState {
                command_name,
                reason,
            } => write!(
                f,
                "shell state for {command_name:?} is incomplete: {reason}"
            ),
            Self::UnresolvedAliasExpansion {
                command_name,
                reason,
            } => {
                write!(
                    f,
                    "alias expansion for {command_name:?} is incomplete: {reason}"
                )
            }
            Self::IndeterminateDispatch {
                command_name,
                reason,
            } => write!(
                f,
                "native dispatch for {command_name:?} is unresolved: {reason}"
            ),
            Self::UncertainFunctionBinding {
                command_name,
                reason,
            } => {
                write!(
                    f,
                    "function binding for {command_name:?} is uncertain: {reason}"
                )
            }
            Self::NoFormMatched { command_name } => {
                write!(f, "no form matched for command {command_name:?}")
            }
            Self::MultipleFormsMatched {
                command_name,
                form_ids,
            } => write!(
                f,
                "multiple forms matched for command {command_name:?}: {:?}",
                form_ids
            ),
            Self::UnknownSubcommand {
                command_name,
                attempted_path,
            } => write!(
                f,
                "unknown subcommand path for command {command_name:?}: {:?}",
                attempted_path
            ),
            Self::UnsupportedProfileFeature {
                command_name,
                reason,
            } => write!(
                f,
                "profile for command {command_name:?} uses unsupported binding feature: {reason}"
            ),
        }
    }
}

impl std::error::Error for BindError {}

pub fn root_option_ownership(
    profile: &CommandProfile,
    projection: &ProjectedInvocation,
) -> Option<crate::ScopedOptions> {
    scoped_options(
        profile.option_scope,
        profile.option_matching,
        profile.option_prefixes,
        projection,
        ArgumentScope::for_invocation(projection),
        profile
            .subcommands
            .as_ref()
            .map_or(&[], |tree| tree.roots.as_slice()),
        &profile.modifiers,
        &profile.forms,
        &profile.argument_regions,
        profile.argument_control_vocabulary.as_ref(),
        profile.option_operand_matcher.as_ref(),
        &profile.exact_option_words,
        &profile.trailing_option_words,
        profile.dash_dash_before_operand,
        native_early_option_rejection(profile, projection),
    )
}

fn native_early_option_rejection(
    profile: &CommandProfile,
    projection: &ProjectedInvocation,
) -> crate::option_scope::EarlyOptionRejection {
    use crate::option_scope::EarlyOptionRejection;
    if profile.trust.source != crate::ProfileSourceKind::BuiltIn || profile.subcommands.is_some() {
        return EarlyOptionRejection::None;
    }
    let declared = |key| profile.extensions.get(key).and_then(serde_json::Value::as_bool) == Some(true);
    if declared("caushell.profile/rejects_unknown_options_before_effects") {
        return EarlyOptionRejection::UnknownOption;
    }
    if declared("caushell.profile/no_path_effects_without_file_operands")
        && let [first, second] = projection.args.as_slice()
        && let Some(first_name) = initial_shell_basename_binding(first)
        && Some(first_name) == initial_shell_basename_binding(second)
    {
        // The argv consists only of two fields derived from the same basename
        // without a prefix. Both are option words or both are file operands.
        // In the former case neither can be a lone '-' or the terminator.
        return EarlyOptionRejection::NoFileOperands;
    }
    EarlyOptionRejection::None
}

fn initial_shell_basename_binding(arg: &crate::ProjectedArg) -> Option<String> {
    use caushell_parse::ScalarArgumentPart;
    use caushell_types::{ImplicitInputSource, RuntimeArgumentDomain};
    let structure = crate::argument_structure(arg);
    if !arg.quoted
        || arg.implicit_input_source != Some(ImplicitInputSource::ShellIteration)
        || !matches!(&arg.runtime_argument_domain,
            Some(RuntimeArgumentDomain::LocalBasename { prefix, .. }) if prefix.is_empty())
        || structure.may_equal("-") || structure.may_equal("--")
    {
        return None;
    }
    let parts = caushell_parse::scalar_word_parts(&arg.text, true, "string", false)?;
    let parameter = match parts.as_slice() {
        [ScalarArgumentPart::Parameter(parameter)]
        | [ScalarArgumentPart::Parameter(parameter), ScalarArgumentPart::Literal(_)] => parameter,
        _ => return None,
    };
    let crate::ShellParameterReference::Variable(name) =
        crate::exact_shell_parameter_reference(parameter)?
    else {
        return None;
    };
    Some(name)
}

fn scoped_options(
    policy: crate::OptionScopePolicy,
    matching: OptionMatchingPolicy,
    prefixes: crate::OptionPrefixPolicy,
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    subcommands: &[SubcommandNode],
    modifiers: &[Modifier],
    forms: &[Form],
    regions: &[crate::ArgumentRegion],
    vocabulary: Option<&crate::ArgumentControlVocabulary>,
    operand_matcher: Option<&crate::OptionOperandMatcher>,
    exact_option_words: &[FlagName],
    trailing_option_words: &[FlagName],
    dash_dash_before_operand: bool,
    early_option_rejection: crate::option_scope::EarlyOptionRejection,
) -> Option<crate::ScopedOptions> {
    if !regions.is_empty() {
        return Some(crate::argument_regions::scan(
            projection, scope, regions, modifiers, forms, vocabulary,
        ));
    }
    match policy {
        crate::OptionScopePolicy::AllArguments => None,
        crate::OptionScopePolicy::LeadingOptions
        | crate::OptionScopePolicy::LeadingOptionsWithOperand
        | crate::OptionScopePolicy::PermutedOptions
        | crate::OptionScopePolicy::PermutedOptionsWithForwarding => {
            Some(crate::option_scope::scan_leading_options(
                projection,
                scope,
                subcommands,
                modifiers,
                forms,
                matching,
                prefixes,
                policy != crate::OptionScopePolicy::LeadingOptions,
                policy == crate::OptionScopePolicy::PermutedOptionsWithForwarding,
                (policy == crate::OptionScopePolicy::LeadingOptionsWithOperand).then_some(1),
                operand_matcher,
                exact_option_words,
                trailing_option_words,
                dash_dash_before_operand,
                early_option_rejection,
            ))
        }
    }
}

fn ensure_option_scope(
    command_name: &str,
    options: Option<&crate::ScopedOptions>,
) -> Result<(), BindError> {
    if let Some(reason) = options.and_then(|options| options.error.as_ref()) {
        return Err(BindError::UnsupportedProfileFeature {
            command_name: command_name.to_string(),
            reason: reason.clone(),
        });
    }
    Ok(())
}

fn match_owned_modifiers<'a>(
    modifiers: &'a [Modifier],
    options: &crate::ScopedOptions,
    preselected: &[SelectedModifier<'_>],
    matching: OptionMatchingPolicy,
) -> Vec<SelectedModifier<'a>> {
    let shape = InvocationShape {
        // Ownership scanning has already decoded canonical flag names.
        // Never split a declared complete word a second time as a cluster.
        option_matching: OptionMatchingPolicy::ExactNames,
        flags: options.flags.iter().map(|(_, flag)| flag.clone()).collect(),
        ..InvocationShape::default()
    };
    let candidates = modifiers
        .iter()
        .filter(|modifier| modifier_matches(modifier, &shape))
        .collect();
    let preselected_ids: Vec<_> = preselected
        .iter()
        .map(|selected| selected.modifier.id.clone())
        .collect();
    filter_modifier_candidates_by_constraints(
        candidates,
        |name| shape.has_flag(name),
        &preselected_ids,
    )
    .into_iter()
    .map(|modifier| SelectedModifier {
        option_matching: matching,
        modifier,
        scope: options.scope,
        option_flag_indices: Some(
            options
                .flags
                .iter()
                .filter(|(_, flag)| modifier.matcher.flag_names().contains(flag))
                .map(|(index, _)| *index)
                .collect(),
        ),
        option_flag_occurrences: Some(
            options
                .flags
                .iter()
                .filter(|(_, flag)| modifier.matcher.flag_names().contains(flag))
                .cloned()
                .collect(),
        ),
    })
    .collect()
}

const BZIP2_MODE_MODIFIERS: [&str; 3] = ["compress", "decompress", "test"];

fn bzip2_effective_mode(options: &crate::ScopedOptions) -> Option<&'static str> {
    if options.ownership_unresolved || options.error.is_some() {
        return None;
    }
    // The ownership scanner preserves argv and cluster order. bzip2 handles
    // short flags first and then long flags, in argv order within each pass.
    // max_by_key retains the last occurrence among flags in the same pass.
    options
        .flags
        .iter()
        .filter_map(|(_, flag)| {
            let spelling = flag.as_str();
            let mode = match spelling {
                "-z" | "--compress" => "compress",
                "-d" | "--decompress" => "decompress",
                "-t" | "--test" => "test",
                _ => return None,
            };
            Some((spelling.starts_with("--"), mode))
        })
        .max_by_key(|(is_long, _)| *is_long)
        .map(|(_, mode)| mode)
}

pub fn select_invocation<'a>(
    profile: &'a CommandProfile,
    projection: &ProjectedInvocation,
) -> Result<InvocationSelection<'a>, BindError> {
    select_invocation_with_option_scope(profile, projection, profile.option_scope)
}

pub(crate) fn select_invocation_with_option_scope<'a>(
    profile: &'a CommandProfile,
    projection: &ProjectedInvocation,
    policy: crate::OptionScopePolicy,
) -> Result<InvocationSelection<'a>, BindError> {
    select_invocation_with_lookup(profile, projection, policy, false)
}

pub(crate) fn select_invocation_with_lookup<'a>(
    profile: &'a CommandProfile,
    projection: &ProjectedInvocation,
    policy: crate::OptionScopePolicy,
    ordinary_native_lookup: bool,
) -> Result<InvocationSelection<'a>, BindError> {
    let prefixed = projection.with_option_prefixes(profile.option_prefixes);
    let projection = prefixed.as_ref();
    if let Some(subcommands) = &profile.subcommands {
        return select_subcommand_invocation(
            profile,
            projection,
            subcommands,
            ordinary_native_lookup,
        );
    }

    let scope = ArgumentScope::for_invocation(projection);
    let mut option_scope = scoped_options(
        policy,
        profile.option_matching,
        profile.option_prefixes,
        projection,
        scope,
        &[],
        &profile.modifiers,
        &profile.forms,
        &profile.argument_regions,
        profile.argument_control_vocabulary.as_ref(),
        profile.option_operand_matcher.as_ref(),
        &profile.exact_option_words,
        &profile.trailing_option_words,
        profile.dash_dash_before_operand,
        native_early_option_rejection(profile, projection),
    );
    // A permuted grammar has no opaque child boundary. After a failed scan,
    // known controls can still select one possible form so its declared
    // hazards (including recursive dispatch) remain visible. Preserve the
    // failure as an operation gap; this does not certify ownership or effects.
    let recovery_error = (profile.opaque_on_unresolved
        && !profile.read_only_control_surface
        && policy == crate::OptionScopePolicy::PermutedOptions)
        .then(|| {
            option_scope.as_ref().and_then(|o| {
                // Invalid declarations fail before argv scanning starts.
                (o.scope.end_index > o.scope.start_index)
                    .then(|| o.error.clone())
                    .flatten()
            })
        })
        .flatten();
    if recovery_error.is_none() {
        ensure_option_scope(profile.primary_name(), option_scope.as_ref())?;
    }
    let modifiers = if let Some(options) = &option_scope {
        match_owned_modifiers(&profile.modifiers, options, &[], profile.option_matching)
    } else {
        match_scoped_modifiers(
            &profile.modifiers,
            projection,
            scope,
            None,
            &[],
            profile.option_matching,
        )
    };
    let mut scan_state = BindingState::with_modifier_context(projection, &modifiers);
    scan_state.set_option_scope(option_scope.as_ref());

    consume_selected_modifiers_for_scanning(&modifiers, &mut scan_state);

    // Only selectors need the effective mode. The binder must still account
    // for every recognized option, including the ones superseded by a later
    // mode flag.
    let effective_modifiers = profile
        .option_environment
        .as_ref()
        .filter(|environment| environment.syntax == crate::OptionEnvironmentSyntax::Bzip2)
        .filter(|_| profile.trust.source == crate::ProfileSourceKind::BuiltIn)
        .and_then(|_| bzip2_effective_mode(option_scope.as_ref()?))
        .filter(|_| {
            modifiers
                .iter()
                .filter(|modifier| BZIP2_MODE_MODIFIERS.contains(&modifier.id.as_str()))
                .count()
                > 1
        })
        .map(|mode| {
            modifiers
                .iter()
                .filter(|modifier| {
                    let id = modifier.id.as_str();
                    !BZIP2_MODE_MODIFIERS.contains(&id) || id == mode
                })
                .cloned()
                .collect::<Vec<_>>()
        });
    let form = select_form_for_scope(
        profile.primary_name(),
        &profile.forms,
        projection,
        scope,
        &scan_state.consumed,
        effective_modifiers.as_deref().unwrap_or(&modifiers),
        &[],
        option_scope.as_ref(),
        profile.option_matching,
        ordinary_native_lookup,
    )?;

    if let Some(options) = &mut option_scope
        && options.ownership_unresolved
        && bare_temporal_alternative_ends_without_effects(profile, projection, form, options)
    {
        options.ownership_unresolved = false;
    }

    let mut residuals = Vec::new();
    if let Some(error) = recovery_error {
        residuals.push(Residual::new(
            ResidualKind::UnboundControlSurface,
            ResidualSurface::Control,
            format!("native option ownership is unresolved: {error}"),
        ));
    }
    if option_scope
        .as_ref()
        .is_some_and(|o| o.ownership_unresolved)
    {
        residuals.push(Residual::new(
            ResidualKind::UnboundControlSurface,
            ResidualSurface::Control,
            ARGUMENT_REGION_OWNERSHIP_GAP,
        ));
    }
    Ok(InvocationSelection {
        option_matching: profile.option_matching,
        form,
        form_scope: scope,
        modifiers,
        subcommand_path: Vec::new(),
        residuals,
        option_terminators: option_scope
            .as_ref()
            .and_then(|options| options.terminator)
            .into_iter()
            .collect(),
        option_scope,
    })
}

/// The attached layout retains the potential file operand. The bare layout
/// consumes it and must independently bind to a declared terminal error with
/// no additional effects. All other layouts retain the ordinary ownership gap.
fn bare_temporal_alternative_ends_without_effects(
    profile: &CommandProfile,
    projection: &ProjectedInvocation,
    attached_form: &Form,
    options: &crate::ScopedOptions,
) -> bool {
    use crate::{ArgumentFieldCount, OptionMatchingPolicy, OptionPrefixPolicy, OptionScopePolicy,
                ProfileSourceKind, StreamInputMode, StreamOutputMode};

    if profile.trust.source != ProfileSourceKind::BuiltIn
        || profile.option_scope != OptionScopePolicy::PermutedOptions
        || profile.option_matching != OptionMatchingPolicy::ShortClusters
        || profile.option_prefixes != OptionPrefixPolicy::DashOnly
        || !profile.exact_option_words.is_empty()
        || !profile.trailing_option_words.is_empty()
        || !profile.argument_regions.is_empty()
        || profile.option_operand_matcher.is_some()
        || options.error.is_some()
        || options.terminator.is_some()
        || options.positionals.as_deref() != Some(&[1])
        || options.scope != ArgumentScope::new(0, 2)
    {
        return false;
    }
    let [option, next] = projection.args.as_slice() else {
        return false;
    };
    let [(0, flag)] = options.flags.as_slice() else {
        return false;
    };
    let flag = flag.as_str();
    let shape = crate::argument_structure(option);
    let next_shape = crate::argument_structure(next);
    if flag.len() != 2 || !flag.starts_with('-')
        || !option.text.starts_with(flag) || option.text.len() <= flag.len()
        || shape.fields != ArgumentFieldCount::ExactlyOne || shape.exact
        || shape.static_prefix != flag || !shape.may_equal(flag)
        || !next_shape.exact_value().is_some_and(|word| {
            !word.is_empty() && !word.starts_with(['-', '+'])
        })
        || !crate::option_scope::temporal_option_is_value_only(flag, &profile.modifiers, &profile.forms)
    {
        return false;
    }

    let Some(contract) = attached_form.stream_contract else {
        return false;
    };
    if contract.stdin_mode != StreamInputMode::Ignored
        || contract.stdout_mode != StreamOutputMode::Opaque
        || contract.stderr_mode != StreamOutputMode::Opaque
        || contract.stdout_from_payload
        || attached_form.stdout_scalar.is_some()
        || attached_form.stdout_records.is_some()
        || attached_form.stdout_growth.is_some()
    {
        return false;
    }

    // Only the option's fixed bytes are substituted into this analysis
    // projection. The command source and the attached layout stay untouched.
    let mut bare = projection.clone();
    bare.args[0].text = flag.into();
    bare.args[0].runtime_data = true;
    bare.args[0].quoted = false;
    bare.args[0].node_kind = "word".into();
    bare.args[0].substitution_shape = None;
    bare.args[0].lexical_field_prefix = None;
    let Ok(selection) = select_invocation(profile, &bare) else {
        return false;
    };
    if selection.form.extensions
        .get("caushell.form/terminal_missing_operands")
        .and_then(serde_json::Value::as_bool) != Some(true)
    {
        return false;
    }
    let bound = bind_invocation(profile, &bare, &selection);
    !bound.operation_semantics_unresolved
        && bound.residuals.is_empty()
        && bound.effects.is_empty()
        && bound.bound_implicit_inputs.is_empty()
        && bound.payload_projections.is_empty()
        && bound.stream_contract == Some(contract)
        && bound.stdout_scalar.is_none()
        && bound.stdout_records.is_none()
        && bound.stdout_growth.is_none()
}

pub fn bind_invocation(
    profile: &CommandProfile,
    projection: &ProjectedInvocation,
    selection: &InvocationSelection<'_>,
) -> BoundInvocation {
    let prefixed = projection.with_option_prefixes(profile.option_prefixes);
    let projection = prefixed.as_ref();
    let mut targets = collect_parameter_targets(selection);
    let split_suffix = crate::sed_payload::separate_backup_suffix(profile, projection, selection);
    let backup;
    if split_suffix.is_some()
        && let Some(target) = targets.iter_mut().find(|t| t.parameter.name.as_str() == "backup_suffix")
    {
        backup = Parameter {
            binding: BindingSpec::FollowingMatchedFlag {
                operand_mode: FlagOperandMode::NextArg,
            },
            ..target.parameter.clone()
        };
        target.parameter = &backup;
    }
    let mut state = BindingState::with_modifier_context(projection, &selection.modifiers);
    let audit_growth = selection
        .form
        .stdout_growth
        .as_ref()
        .is_some_and(|growth| match growth {
            crate::StreamGrowthContract::Continuous {
                finite_count_slots, ..
            } => !finite_count_slots.is_empty(),
            _ => true,
        });
    let audit_scalar = matches!(
        selection.form.stdout_scalar,
        Some(crate::StdoutScalarShape::ArithmeticText | crate::StdoutScalarShape::UnsignedDecimal)
    );
    state.audit_operation_semantics = profile.opaque_on_unresolved || audit_growth || audit_scalar;
    if state.audit_operation_semantics {
        state.flag_operand_indices = vec![false; projection.args.len()];
    }
    state.set_option_scope(selection.option_scope.as_ref());
    for index in &selection.option_terminators {
        state.consumed[*index] = true;
    }
    let mut parameter_results = vec![None; targets.len()];
    let mut residuals = selection.residuals.clone();

    // Bind flag-attached values first so they are not later mistaken as plain positionals.
    for (index, target) in targets.iter().enumerate() {
        if is_flag_binding(&target.parameter.binding) {
            parameter_results[index] = bind_parameter_target(target, &mut state, &mut residuals);
        }
    }

    // A flag-only option can share a token with an operand-taking final option
    // (`-up /tmp`). Let that option claim the token and its operand first.
    consume_flag_only_modifiers_for_binding(&selection.modifiers, &mut state);

    for (index, target) in targets.iter().enumerate() {
        if !is_flag_binding(&target.parameter.binding) {
            parameter_results[index] = bind_parameter_target(target, &mut state, &mut residuals);
        }
    }

    let mut bound = BoundInvocation::new(
        profile.identity.canonical_name.clone(),
        selection.form.id.clone(),
    )
    .with_subcommand_path(selection.subcommand_path.clone());
    bound.stream_contract = selection.form.stream_contract;
    bound.stdout_growth = selection.form.stdout_growth.clone();
    bound.stdout_records = selection.form.stdout_records.clone();
    bound.stdout_scalar = selection.form.stdout_scalar;
    bound.stdout_scalar_inputs = selection.form.stdout_scalar_inputs.clone();
    if let Some(options) = &selection.option_scope {
        bound.argument_regions.clone_from(&options.argument_regions);
        if options.ownership_unresolved {
            for &(index, control) in &options.unresolved_indices {
                let span = &projection.args[index].span;
                bound.unresolved_argument_spans
                    .entry((span.start_byte, span.end_byte))
                    .and_modify(|prior| *prior = (*prior).max(control))
                    .or_insert(control);
            }
        }
    }

    for (index, bound_parameter) in parameter_results.into_iter().enumerate() {
        if let Some(mut parameter) = bound_parameter {
            for constraint in &targets[index].parameter.value_constraints {
                if let ValueConstraint::RequireMatch(regex) = constraint
                    && parameter.values.iter().any(|value| {
                        if let BoundValue::ImplicitInput {
                            domain: Some(caushell_types::RuntimeArgumentDomain::LiteralSet { values }),
                            origin: Some(origin), ..
                        } = value && origin.single_field {
                            return values.is_empty() || values.iter().any(|text| !regex.regex().is_match(text));
                        }
                        if let BoundValue::Argument { span, text, binding_source, .. } = value
                            && let Some(arg) = projection.args.iter().find(|arg| &arg.span == span)
                            && arg.node_kind == "runtime_scalar"
                            && let Some(caushell_types::RuntimeArgumentDomain::LiteralSet { values }) =
                                &arg.runtime_argument_domain
                        {
                            if text == &arg.text {
                                return values.is_empty() || values.iter().any(|v| !regex.regex().is_match(v));
                            }
                            if let ArgumentBindingSource::MatchedModifierFlag { flag_name, flag_span, .. } = binding_source
                                && span == flag_span
                            {
                                return values.is_empty() || values.iter().any(|v| {
                                    !v.split_once('=').is_some_and(|(flag, operand)| {
                                        flag == flag_name.as_str() && regex.regex().is_match(operand)
                                    })
                                });
                            }
                        }
                        !matches!(crate::project_value(&crate::ValueProjection::Identity, value),
                            Some(crate::SemanticValueResolution::Known(text)) if regex.regex().is_match(&text))
                    })
                {
                    // Keep original values and all known effects, including
                    // code-loading/dispatch effects that can still prove Deny.
                    bound.operation_semantics_unresolved = true;
                    residuals.push(Residual::new(
                        ResidualKind::UnboundControlSurface,
                        ResidualSurface::Control,
                        format!("parameter {} is not completely proved by its declared value grammar", parameter.name.as_str()),
                    ).for_slot(parameter.name.as_str()));
                }
            }
            if targets[index].modifier.is_some() && form_suppresses_modifier_effects(selection.form)
            {
                // A suppressed modifier must not regain its effect-bearing
                // virtual slots during the post-materialization refresh.
                parameter.structured_projection = None;
                if selection
                    .form
                    .extensions
                    .get("caushell.form/suppress_modifier_semantics")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    // A proven native early-exit mode still owns and audits
                    // its argv values, but does not access files or evaluate
                    // payloads named by otherwise operational options.
                    parameter.semantic = SemanticType::PlainValue;
                }
            }
            bound.bound_parameters.push(parameter);
        } else if !targets[index].parameter.cardinality.is_optional()
            && targets[index]
                .parameter
                .value_constraints
                .iter()
                .any(|constraint| matches!(constraint, ValueConstraint::RequireMatch(_)))
        {
            bound.operation_semantics_unresolved = true;
        }
    }

    certify_operand_ownership(&mut bound, projection, selection.option_scope.as_ref());

    for implicit_input in &selection.form.implicit_inputs {
        bound.bound_implicit_inputs.push(BoundImplicitInput::new(
            implicit_input.source,
            implicit_input.semantic.clone(),
        ));
    }

    for selected_modifier in &selection.modifiers {
        bound
            .applied_modifiers
            .push(selected_modifier.modifier.id.clone());
    }

    bind_runtime_argument_sources(&mut bound, projection);
    bound.modifier_parameter_flags = state.modifier_parameter_flags.clone();
    bound.owned_option_flags = owned_option_flags(projection, &selection.modifiers);
    crate::structured_projection::project_parameters(
        &mut bound,
        targets
            .iter()
            .filter(|t| t.modifier.is_none() || !form_suppresses_modifier_effects(selection.form))
            .map(|t| projection_parameter_context(t, &state)),
    );
    bound.payload_projections = selection.form.payload_projections.clone();
    crate::refresh_payload_projections(&mut bound, None);

    let bound_slots: BTreeSet<_> = bound
        .bound_parameters
        .iter()
        .filter(|parameter| !parameter.semantic_values_are_inapplicable())
        .map(|parameter| parameter.name.clone())
        .collect();

    let bound_implicit_sources: BTreeSet<_> = bound
        .bound_implicit_inputs
        .iter()
        .map(|input| input.source)
        .collect();

    emit_effects(
        &selection.form.effects,
        &bound_slots,
        &bound_implicit_sources,
        &mut bound,
    );

    if !form_suppresses_modifier_effects(selection.form) {
        for selected_modifier in &selection.modifiers {
            if !modifier_effects_apply(
                selected_modifier,
                &selection.modifiers,
                projection,
                &bound.form_id,
                &bound.bound_parameters,
            ) {
                continue;
            }
            emit_effects(
                &selected_modifier.modifier.effects,
                &bound_slots,
                &bound_implicit_sources,
                &mut bound,
            );
        }
    }

    if let Some(suffix) = split_suffix {
        crate::sed_payload::add_backup_writes(&mut bound, &suffix);
    }
    bound.stdout_growth_complete = true;
    if state.audit_operation_semantics {
        let mut accounting_gaps = Vec::new();
        collect_unresolved_arguments(&state, selection, &mut accounting_gaps);
        bound.stdout_growth_complete = accounting_gaps.is_empty();
        bound.stdout_scalar_complete = audit_scalar
            && accounting_gaps.is_empty()
            && selection.form.stdout_scalar_argv_grammar.is_none_or(|grammar| match grammar {
                crate::StdoutScalarArgvGrammar::IntegerInfix => integer_infix_argv(projection),
            });
        if profile.opaque_on_unresolved {
            residuals.extend(accounting_gaps);
        }
    }
    if selection
        .option_scope
        .as_ref()
        .is_some_and(|o| o.retains_positional_default)
    {
        let positional_slots: BTreeSet<_> = selection
            .form
            .parameters
            .iter()
            .filter(|p| p.binding == BindingSpec::RemainingPositionals)
            .map(|p| &p.name)
            .collect();
        let defaults: Vec<_> = bound
            .effects
            .iter()
            .filter_map(|effect| {
                let EffectTarget::ConfiguredPath(path) = &effect.target else {
                    return None;
                };
                if path.default_value.is_none()
                    || path.sources.is_empty()
                    || !path
                        .sources
                        .iter()
                        .all(|s| positional_slots.contains(&s.slot))
                {
                    return None;
                }
                let mut fallback = effect.clone();
                let EffectTarget::ConfiguredPath(path) = &mut fallback.target else {
                    unreachable!()
                };
                path.sources.clear();
                Some(fallback)
            })
            .collect();
        bound.effects.extend(defaults);
    }
    if selection.form.operation_semantics_unresolved {
        residuals.push(Residual::new(
            ResidualKind::UnboundControlSurface,
            ResidualSurface::Control,
            format!(
                "form {} declares unresolved tool-owned operation semantics",
                selection.form.id.as_str()
            ),
        ));
    }
    bound.residuals = residuals;
    bound.operation_semantics_unresolved |= profile.opaque_on_unresolved
        && bound.residuals.iter().any(|residual| {
            !(profile.read_only_control_surface
                && residual.kind == ResidualKind::UnboundControlSurface)
        });
    bound.operation_semantics_unresolved |= state.binding_boundary_unresolved
        || selection.form.operation_semantics_unresolved
        || selection.option_scope.as_ref().is_some_and(|options| {
            // A form that uses operand count to distinguish two native
            // interpretations cannot borrow the profile's read-only fallback
            // when a runtime word can change option ownership.
            options.error.is_some()
                || (options.ownership_unresolved
                    && selection
                        .form
                        .extensions
                        .get("caushell.form/require_proven_option_ownership")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true))
        });
    bound
}

fn certify_operand_ownership(
    bound: &mut BoundInvocation,
    projection: &ProjectedInvocation,
    options: Option<&crate::ScopedOptions>,
) {
    let Some(options) = options.filter(|o| !o.ownership_unresolved && o.error.is_none()) else {
        return;
    };
    // Only unresolved lexical pathname generation needs a cross-layer
    // certificate today. Exact/native values already carry their bytes;
    // ordinary invocations do not allocate the source-span ownership map.
    if !bound
        .bound_parameters
        .iter()
        .flat_map(|p| &p.values)
        .any(|value| {
            matches!(value, BoundValue::Argument {
            text, materialization: crate::BoundArgumentMaterialization::Literal, ..
        } if text.contains(['*', '?', '[']))
        })
    {
        return;
    }
    let mut spans = BTreeMap::new();
    for (index, arg) in projection.args.iter().enumerate() {
        let entry = spans
            .entry((arg.span.start_byte, arg.span.end_byte))
            .or_insert((true, true));
        entry.0 &= options.is_positional(index);
        entry.1 &= !options
            .argument_regions
            .iter()
            .any(|region| index >= region.command_index && index < region.end_index);
    }
    for value in bound
        .bound_parameters
        .iter_mut()
        .flat_map(|p| &mut p.values)
    {
        let BoundValue::Argument {
            span,
            binding_source,
            ownership,
            ..
        } = value
        else {
            continue;
        };
        // A span can represent multiple brace-expanded words. Require every
        // field with that source identity to have the same data ownership.
        let Some((all_positionals, outside_child)) = spans.get(&(span.start_byte, span.end_byte))
        else {
            continue;
        };
        if *outside_child
            && (*all_positionals
                || matches!(
                    binding_source,
                    ArgumentBindingSource::FollowingFlag { .. }
                        | ArgumentBindingSource::MatchedModifierFlag { .. }
                ))
        {
            *ownership = crate::ArgumentOwnership::Operand;
        }
    }
}

/// Whole-argv accounting is opt-in: the legacy binder intentionally tolerates
/// unconsumed syntax. A token consumed by a known flag-only member of a short
/// cluster does not prove the rest of that cluster is modeled.
fn collect_unresolved_arguments(
    state: &BindingState<'_, '_>,
    selection: &InvocationSelection<'_>,
    residuals: &mut Vec<Residual>,
) {
    for index in &state.unbound_flag_operands {
        residuals.push(Residual::new(
            ResidualKind::UnboundControlSurface,
            ResidualSurface::Control,
            format!(
                "option operand could not be bound at argument {index}: {:?}",
                state.projection.args[*index].text
            ),
        ));
    }
    let mut declared_short_flags = state.declared_short_flags.clone();
    let mut cluster_stoppers = state.short_flags_allowing_attached_operands.clone();
    // A declared option-parser terminator owns the rest of its token too.
    // Do not re-audit those bytes as flags after the scanner has stopped.
    for selected in &state.selected_modifiers {
        if selected.modifier.ends_option_scope {
            cluster_stoppers.extend(
                selected
                    .modifier
                    .matcher
                    .flag_names()
                    .iter()
                    .map(|flag| flag.as_str().to_string()),
            );
        }
    }
    for parameter in &selection.form.parameters {
        if let BindingSpec::FollowingFlag {
            flag_name,
            operand_mode,
        } = &parameter.binding
        {
            if short_flag_char(flag_name.as_str()).is_some() {
                declared_short_flags.insert(flag_name.as_str().to_string());
                if matches!(
                    operand_mode,
                    FlagOperandMode::NextArg
                        | FlagOperandMode::OptionalNextArg
                        | FlagOperandMode::InlineOrShortAttached
                        | FlagOperandMode::OptionalInlineOrShortAttached
                ) {
                    cluster_stoppers.insert(flag_name.as_str().to_string());
                }
            }
        }
    }
    for (index, arg) in state.projection.args.iter().enumerate() {
        if arg.kind == ProjectedArgKind::DashDash {
            continue;
        }
        if state.flag_operand_indices[index] {
            // Option values and explicit argument-prefix bindings are data,
            // not an unmodeled short-option cluster. Use argv indices, never spans.
            continue;
        }
        if arg.kind == ProjectedArgKind::Positional && index < selection.form_scope.start_index {
            // Selection already accounted for the subcommand path. These
            // tokens precede the selected node's owned option scope; that
            // scope must not reclassify them as unmodeled options.
            continue;
        }
        let positional = state.is_positional(index);
        let unconsumed = !state.consumed[index];
        // Scoped decoding already proved the complete token or retained its
        // scan error. Do not redo a different lexical grammar on owned words.
        let partial_cluster = state.option_flag_names.is_none()
            && !positional
            && selection.option_matching == OptionMatchingPolicy::ShortClusters
            && arg.text.starts_with(['-', '+'])
            && !arg.text.starts_with("--")
            && !arg.text.starts_with("++")
            && arg.text.len() > 2
            && !state.selected_modifiers.iter().any(|selected| {
                selected
                    .modifier
                    .matcher
                    .flag_names()
                    .iter()
                    .any(|name| name.as_str() == arg.text)
            })
            && {
                let mut unknown = false;
                for ch in arg.text[1..].chars() {
                    let flag = format!("{}{ch}", &arg.text[..1]);
                    if !declared_short_flags.contains(&flag) {
                        unknown = true;
                        break;
                    }
                    if cluster_stoppers.contains(&flag) {
                        // Remaining bytes are an operand or follow a declared
                        // parser terminator, not additional cluster members.
                        break;
                    }
                }
                unknown
            };
        if unconsumed || partial_cluster {
            residuals.push(Residual::new(
                if positional {
                    ResidualKind::UnboundData
                } else {
                    ResidualKind::UnmodeledModifier
                },
                if positional {
                    ResidualSurface::Data
                } else {
                    ResidualSurface::Control
                },
                format!("argument {index} is not fully modeled: {:?}", arg.text),
            ));
        }
    }
}

pub(crate) fn bind_modifier_only_invocation(
    profile: &CommandProfile,
    projection: &ProjectedInvocation,
) -> Option<BoundInvocation> {
    let prefixed = projection.with_option_prefixes(profile.option_prefixes);
    let projection = prefixed.as_ref();
    let scope = ArgumentScope::for_invocation(projection);
    let (modifiers, option_scope, option_terminators, subcommand_path) =
        if let Some(subcommands) = &profile.subcommands {
            let scan = scan_subcommand_path(profile, projection, subcommands);
            let options = if scan.dispatch_override.is_some() {
                scan.node_options
            } else if scan.selected_node.is_some() {
                scan.node_options
            } else {
                scan.root_options
            };
            (
                scan.selected_modifiers,
                options,
                scan.option_terminators,
                scan.path,
            )
        } else {
            let root_options = root_option_ownership(profile, projection);
            let modifiers = if let Some(options) = &root_options {
                match_owned_modifiers(&profile.modifiers, options, &[], profile.option_matching)
            } else {
                match_scoped_modifiers(
                    &profile.modifiers,
                    projection,
                    scope,
                    None,
                    &[],
                    profile.option_matching,
                )
            };
            let terminators = root_options
                .as_ref()
                .and_then(|options| options.terminator)
                .into_iter()
                .collect::<Vec<_>>();
            (modifiers, root_options, terminators, Vec::new())
        };

    if modifiers.is_empty() {
        return None;
    }

    let targets = collect_modifier_parameter_targets(&modifiers);
    let mut state = BindingState::with_modifier_context(projection, &modifiers);
    state.set_option_scope(option_scope.as_ref());
    for index in option_terminators {
        state.consumed[index] = true;
    }
    let mut parameter_results = vec![None; targets.len()];
    let mut residuals = Vec::new();

    for (index, target) in targets.iter().enumerate() {
        if is_flag_binding(&target.parameter.binding) {
            parameter_results[index] = bind_parameter_target(target, &mut state, &mut residuals);
        }
    }

    for (index, target) in targets.iter().enumerate() {
        if !is_flag_binding(&target.parameter.binding) {
            parameter_results[index] = bind_parameter_target(target, &mut state, &mut residuals);
        }
    }

    let mut bound = BoundInvocation::new(
        profile.identity.canonical_name.clone(),
        FormId::new("__modifier_only__"),
    )
    .with_subcommand_path(subcommand_path);

    for bound_parameter in parameter_results.into_iter().flatten() {
        bound.bound_parameters.push(bound_parameter);
    }

    for selected_modifier in &modifiers {
        bound
            .applied_modifiers
            .push(selected_modifier.modifier.id.clone());
    }

    bind_runtime_argument_sources(&mut bound, projection);
    bound.modifier_parameter_flags = state.modifier_parameter_flags.clone();
    bound.owned_option_flags = owned_option_flags(projection, &modifiers);
    crate::structured_projection::project_parameters(
        &mut bound,
        targets
            .iter()
            .map(|t| projection_parameter_context(t, &state)),
    );

    let bound_slots: BTreeSet<_> = bound
        .bound_parameters
        .iter()
        .filter(|parameter| !parameter.semantic_values_are_inapplicable())
        .map(|parameter| parameter.name.clone())
        .collect();
    let bound_implicit_sources = BTreeSet::new();

    for selected_modifier in &modifiers {
        if !modifier_effects_apply(
            selected_modifier,
            &modifiers,
            projection,
            &bound.form_id,
            &bound.bound_parameters,
        ) {
            continue;
        }
        emit_effects(
            &selected_modifier.modifier.effects,
            &bound_slots,
            &bound_implicit_sources,
            &mut bound,
        );
    }

    bound.residuals = residuals;
    Some(bound)
}

/// Preserve scanner ownership for parameterless switches as well as options
/// with operands. A selected root modifier keeps its own scope after dispatch
/// into a subcommand; operand text is never rescanned as a flag.
fn owned_option_flags(
    projection: &ProjectedInvocation,
    modifiers: &[SelectedModifier<'_>],
) -> Vec<ArgumentBindingSource> {
    let mut occurrences = modifiers
        .iter()
        .filter_map(|modifier| modifier.option_flag_occurrences.as_ref())
        .flatten()
        .cloned()
        .collect::<Vec<_>>();
    occurrences.sort();
    occurrences.dedup();
    occurrences
        .into_iter()
        .filter_map(|(index, flag_name)| {
            projection
                .args
                .get(index)
                .map(|arg| ArgumentBindingSource::FollowingFlag {
                    flag_name,
                    flag_span: arg.span.clone(),
                })
        })
        .collect()
}

pub(crate) fn implicit_argument(argument: &crate::ProjectedArg) -> Option<BoundValue> {
    Some(BoundValue::ImplicitInput {
        source: ImplicitInputSource::from_caushell_types_implicit_input_source(
            argument.implicit_input_source?,
        ),
        domain: argument.runtime_argument_domain.clone(),
        origin: Some(crate::BoundImplicitArgumentOrigin {
            span: argument.span.clone(),
            single_field: argument.node_kind == "runtime_scalar",
        }),
    })
}

fn bind_runtime_argument_sources(bound: &mut BoundInvocation, projection: &ProjectedInvocation) {
    for parameter in &mut bound.bound_parameters {
        for value in &mut parameter.values {
            let BoundValue::Argument {
                span,
                text,
                node_kind,
                materialization,
                ..
            } = value
            else {
                continue;
            };
            let exact = projection.args.iter().find(|argument| {
                argument.span == *span && argument.text == *text && argument.node_kind == *node_kind
            });
            let mut same_span = projection
                .args
                .iter()
                .filter(|argument| argument.span == *span);
            let only_span = same_span.next().filter(|_| same_span.next().is_none());
            let Some(argument) = exact.or(only_span) else {
                continue;
            };
            if let Some(input) = implicit_argument(argument) {
                *value = input;
            } else if argument.runtime_data {
                *materialization = crate::BoundArgumentMaterialization::RuntimeData;
            }
        }
        crate::refresh_parameter_semantic_values(parameter);
    }
}

pub fn select_form<'a>(
    profile: &'a CommandProfile,
    shape: &InvocationShape,
) -> Result<&'a Form, BindError> {
    let mut shape = shape.clone();
    shape.option_matching = profile.option_matching;
    shape
        .exact_option_words
        .clone_from(&profile.exact_option_words);
    if shape
        .argument_templates
        .values()
        .any(|s| s.fields != crate::ArgumentFieldCount::ExactlyOne)
        || profile
            .forms
            .iter()
            .any(|form| scoped_selector_certainty(&form.selector, &shape).is_none())
    {
        return Err(BindError::IndeterminateDispatch {
            command_name: profile.primary_name().to_owned(),
            reason: "runtime argv content cannot determine the invocation form".into(),
        });
    }
    select_form_from_forms(profile.primary_name(), &profile.forms, &shape)
}

pub fn match_modifiers<'a>(
    profile: &'a CommandProfile,
    shape: &InvocationShape,
) -> Vec<&'a Modifier> {
    let declared_short_flags = declared_short_modifier_flags(&profile.modifiers);
    let short_flags_allowing_attached_operands =
        short_flags_allowing_attached_operands(&profile.modifiers);
    let mut shape = shape.clone();
    shape.option_matching = profile.option_matching;
    shape
        .exact_option_words
        .clone_from(&profile.exact_option_words);
    let candidates: Vec<&Modifier> = profile
        .modifiers
        .iter()
        .filter(|modifier| modifier_matches(modifier, &shape))
        .collect();

    filter_modifier_candidates_by_constraints(
        candidates,
        |flag_name| {
            constraint_flag_matches_in_shape(
                &shape,
                flag_name,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
            )
        },
        &shape.matched_modifiers,
    )
}

struct SubcommandScan<'p, 'a> {
    root_options: Option<crate::ScopedOptions>,
    node_options: Option<crate::ScopedOptions>,
    option_terminators: Vec<usize>,
    selected_modifiers: Vec<SelectedModifier<'a>>,
    scan_state: BindingState<'p, 'a>,
    path: Vec<String>,
    scan_start: usize,
    selected_node: Option<&'a SubcommandNode>,
    dispatch_override: Option<(&'a crate::DispatchOverride, ArgumentScope)>,
    error: Option<BindError>,
}

fn dispatch_override_forms<'a>(
    profile: &'a CommandProfile,
    projection: &ProjectedInvocation,
    path: &[String],
    start: usize,
) -> Result<Option<&'a crate::DispatchOverride>, BindError> {
    let rules = profile.dispatch_overrides.iter().filter(|rule| {
        rule.subcommand_depth == path.len()
            && (rule.subcommand_paths.is_empty() || rule.subcommand_paths.iter().any(|p| p == path))
    });
    if rules.clone().next().is_none() {
        return Ok(None);
    }
    let unresolved = || BindError::IndeterminateDispatch {
        command_name: profile.primary_name().to_owned(),
        reason: "runtime argv cannot determine the pre-dispatch mode".into(),
    };
    // Expansion in an earlier option operand can move the native boundary.
    if projection.args[..start]
        .iter()
        .any(|arg| crate::argument_structure(arg).fields != crate::ArgumentFieldCount::ExactlyOne)
    {
        return Err(unresolved());
    }
    // A disappearing word exposes the next argument to the same dispatch check.
    for (index, arg) in projection.args[start..].iter().enumerate() {
        let structure = crate::argument_structure(arg);
        for rule in rules.clone() {
            if rule.first_arguments.iter().any(|word| structure.may_equal(word)) {
                return if index == 0 && structure.exact {
                    Ok(Some(rule))
                } else {
                    Err(unresolved())
                };
            }
        }
        if structure.fields == crate::ArgumentFieldCount::ExactlyOne {
            break;
        }
    }
    Ok(None)
}

fn scan_subcommand_path<'p, 'a>(
    profile: &'a CommandProfile,
    projection: &'p ProjectedInvocation,
    subcommands: &'a SubcommandTree,
) -> SubcommandScan<'p, 'a> {
    let root_scope = ArgumentScope::for_invocation(projection);
    let root_options = root_option_ownership(profile, projection);
    let mut error = ensure_option_scope(profile.primary_name(), root_options.as_ref()).err();
    let mut option_terminators: Vec<_> = root_options
        .as_ref()
        .and_then(|options| options.terminator)
        .into_iter()
        .collect();
    let mut selected_modifiers = if let Some(options) = &root_options {
        match_owned_modifiers(&profile.modifiers, options, &[], profile.option_matching)
    } else {
        match_leading_root_modifiers(
            &profile.modifiers,
            projection,
            root_scope,
            subcommands,
            profile.option_matching,
        )
    };
    let mut scan_state = BindingState::with_modifier_context(projection, &selected_modifiers);
    scan_state.set_option_scope(root_options.as_ref());

    consume_selected_modifiers_for_scanning(&selected_modifiers, &mut scan_state);

    let mut path = Vec::new();
    let mut scan_start = 0;
    let mut children = subcommands.roots.as_slice();
    let mut selected_node = None;
    let mut node_options = None;
    let mut dispatch_override = None;

    if !profile.dispatch_overrides.is_empty()
        && root_options
            .as_ref()
            .is_none_or(|options| options.terminator.is_none())
    {
        let start = root_options
            .as_ref()
            .map_or(0, |options| options.scope.end_index);
        match dispatch_override_forms(profile, projection, &[], start) {
            Ok(Some(forms)) => {
                let prefix = scoped_options(
                    profile.option_scope,
                    profile.option_matching,
                    profile.option_prefixes,
                    projection,
                    ArgumentScope::new(0, start),
                    &subcommands.roots,
                    &profile.modifiers,
                    &profile.forms,
                    &profile.argument_regions,
                    profile.argument_control_vocabulary.as_ref(),
                    profile.option_operand_matcher.as_ref(),
                    &profile.exact_option_words,
                    &profile.trailing_option_words,
                    profile.dash_dash_before_operand,
                    crate::option_scope::EarlyOptionRejection::None,
                );
                if let Err(problem) = ensure_option_scope(profile.primary_name(), prefix.as_ref()) {
                    error = Some(problem);
                } else {
                    dispatch_override =
                        Some((forms, ArgumentScope::new(start, projection.args.len())));
                    error = None;
                }
            }
            Err(problem) => error = Some(problem),
            Ok(None) => {}
        }
        if root_options
            .as_ref()
            .is_some_and(|options| options.error.is_some())
            && dispatch_override.is_none()
        {
            error = Some(BindError::IndeterminateDispatch {
                command_name: profile.primary_name().to_owned(),
                reason: "global option ownership does not determine the dispatch boundary".into(),
            });
        }
    }

    while let Some((index, text)) = next_unconsumed_operand_from(
        projection,
        &scan_state.consumed,
        scan_start,
        if selected_node.is_none() {
            root_options.as_ref()
        } else {
            node_options.as_ref()
        },
    ) {
        if error.is_some() || dispatch_override.is_some() {
            break;
        }
        let argument = &projection.args[index];
        if argument.runtime_argument_domain.as_ref()
            .is_some_and(caushell_types::RuntimeArgumentDomain::is_spelling_template)
        {
            let structure = crate::argument_structure(argument);
            if !children.is_empty()
                && (structure.fields != crate::ArgumentFieldCount::ExactlyOne
                    || children.iter().any(|node| {
                        structure.may_equal(&node.name)
                            || node.aliases.iter().any(|alias| structure.may_equal(alias))
                    }))
            {
                error = Some(BindError::IndeterminateDispatch {
                    command_name: profile.primary_name().to_owned(),
                    reason: "runtime argv content cannot determine the subcommand".into(),
                });
                break;
            }
        }
        let Some(node) = find_subcommand_node(children, text) else {
            break;
        };

        path.push(node.name.clone());
        scan_state.consumed[index] = true;
        scan_start = index + 1;

        let node_scope = ArgumentScope::new(scan_start, projection.args.len());
        match dispatch_override_forms(profile, projection, &path, scan_start) {
            Ok(Some(forms)) => {
                dispatch_override = Some((forms, node_scope));
                break;
            }
            Err(problem) => {
                error = Some(problem);
                break;
            }
            Ok(None) => {}
        }
        node_options = scoped_options(
            node.option_scope,
            node.option_matching,
            profile.option_prefixes,
            projection,
            node_scope,
            &node.children,
            &node.modifiers,
            &node.forms,
            &[],
            None,
            None,
            &[],
            &[],
            false,
            crate::option_scope::EarlyOptionRejection::None,
        );
        error = ensure_option_scope(profile.primary_name(), node_options.as_ref()).err();
        let node_modifiers = if let Some(options) = &node_options {
            match_owned_modifiers(
                &node.modifiers,
                options,
                &selected_modifiers,
                node.option_matching,
            )
        } else {
            match_scoped_modifiers(
                &node.modifiers,
                projection,
                node_scope,
                Some(&scan_state.consumed),
                &selected_modifiers,
                node.option_matching,
            )
        };

        selected_modifiers.extend(node_modifiers.iter().cloned());
        scan_state.set_modifier_context(&selected_modifiers);
        scan_state.set_option_scope(node_options.as_ref());
        option_terminators.extend(node_options.as_ref().and_then(|options| options.terminator));
        consume_selected_modifiers_for_scanning(&node_modifiers, &mut scan_state);

        selected_node = Some(node);
        children = node.children.as_slice();
    }

    if let Some((rule, scope)) = dispatch_override {
        node_options = scoped_options(
            rule.option_scope,
            profile.option_matching,
            profile.option_prefixes,
            projection,
            scope,
            &[],
            &rule.modifiers,
            &rule.forms,
            &[],
            None,
            None,
            &[],
            &[],
            false,
            crate::option_scope::EarlyOptionRejection::None,
        );
        if let Err(problem) = ensure_option_scope(profile.primary_name(), node_options.as_ref()) {
            error = Some(BindError::IndeterminateDispatch {
                command_name: profile.primary_name().to_owned(),
                reason: problem.to_string(),
            });
        } else if node_options
            .as_ref()
            .is_some_and(|options| options.ownership_unresolved)
        {
            error = Some(BindError::IndeterminateDispatch {
                command_name: profile.primary_name().to_owned(),
                reason: "pre-dispatch option ownership is unresolved".into(),
            });
        }
        let modifiers = if let Some(options) = &node_options {
            match_owned_modifiers(
                &rule.modifiers,
                options,
                &selected_modifiers,
                profile.option_matching,
            )
        } else {
            match_scoped_modifiers(
                &rule.modifiers,
                projection,
                scope,
                Some(&scan_state.consumed),
                &selected_modifiers,
                profile.option_matching,
            )
        };
        selected_modifiers.extend(modifiers.iter().cloned());
        scan_state.set_modifier_context(&selected_modifiers);
        scan_state.set_option_scope(node_options.as_ref());
        option_terminators.extend(node_options.as_ref().and_then(|options| options.terminator));
        consume_selected_modifiers_for_scanning(&modifiers, &mut scan_state);
    }

    SubcommandScan {
        root_options,
        node_options,
        option_terminators,
        selected_modifiers,
        scan_state,
        path,
        scan_start,
        selected_node,
        dispatch_override,
        error,
    }
}

fn select_subcommand_invocation<'a>(
    profile: &'a CommandProfile,
    projection: &ProjectedInvocation,
    subcommands: &'a SubcommandTree,
    ordinary_native_lookup: bool,
) -> Result<InvocationSelection<'a>, BindError> {
    // Successful selection and partial binding share the same ownership scan.
    let SubcommandScan {
        root_options,
        node_options,
        option_terminators,
        selected_modifiers,
        scan_state,
        path,
        scan_start,
        selected_node,
        dispatch_override,
        error,
    } = scan_subcommand_path(profile, projection, subcommands);
    if let Some(error) = error {
        return Err(error);
    }
    let root_scope = ArgumentScope::for_invocation(projection);

    if let Some((rule, scope)) = dispatch_override {
        let form = select_form_for_scope(
            profile.primary_name(),
            &rule.forms,
            projection,
            scope,
            &scan_state.consumed,
            &selected_modifiers,
            &path,
            node_options.as_ref(),
            profile.option_matching,
            ordinary_native_lookup,
        )
        .map_err(|problem| BindError::IndeterminateDispatch {
            command_name: profile.primary_name().to_owned(),
            reason: problem.to_string(),
        })?;
        return Ok(InvocationSelection {
            option_matching: profile.option_matching,
            form,
            form_scope: scope,
            modifiers: selected_modifiers,
            subcommand_path: path,
            residuals: if node_options
                .as_ref()
                .is_some_and(|options| options.ownership_unresolved)
            {
                vec![Residual::new(
                    ResidualKind::UnboundControlSurface,
                    ResidualSurface::Control,
                    "pre-dispatch argument ownership is unresolved",
                )]
            } else {
                Vec::new()
            },
            option_scope: node_options,
            option_terminators,
        });
    }

    let Some(node) = selected_node else {
        if !profile.forms.is_empty() {
            let form = select_form_for_scope(
                profile.primary_name(),
                &profile.forms,
                projection,
                root_scope,
                &scan_state.consumed,
                &selected_modifiers,
                &[],
                root_options.as_ref(),
                profile.option_matching,
                ordinary_native_lookup,
            )?;

            return Ok(InvocationSelection {
                option_matching: profile.option_matching,
                form,
                form_scope: root_scope,
                modifiers: selected_modifiers,
                subcommand_path: Vec::new(),
                residuals: Vec::new(),
                option_scope: root_options,
                option_terminators,
            });
        }

        if let Some((_, text)) =
            next_unconsumed_positional_from(projection, &scan_state.consumed, 0)
        {
            return Err(BindError::UnknownSubcommand {
                command_name: profile.primary_name().to_string(),
                attempted_path: vec![text.to_string()],
            });
        }

        return Err(BindError::NoFormMatched {
            command_name: profile.primary_name().to_string(),
        });
    };

    let form_scope = ArgumentScope::new(scan_start, projection.args.len());
    match select_form_for_scope(
        profile.primary_name(),
        &node.forms,
        projection,
        form_scope,
        &scan_state.consumed,
        &selected_modifiers,
        &path,
        node_options.as_ref(),
        node.option_matching,
        ordinary_native_lookup,
    ) {
        Ok(form) => Ok(InvocationSelection {
            option_matching: node.option_matching,
            form,
            form_scope,
            modifiers: selected_modifiers,
            subcommand_path: path,
            residuals: Vec::new(),
            option_scope: node_options,
            option_terminators,
        }),
        Err(BindError::NoFormMatched { .. }) => {
            if let Some((_, text)) =
                next_unconsumed_positional_from(projection, &scan_state.consumed, scan_start)
            {
                let mut attempted_path = path;
                attempted_path.push(text.to_string());

                return unknown_subcommand_error(profile.primary_name(), attempted_path, node);
            }

            Err(BindError::NoFormMatched {
                command_name: profile.primary_name().to_string(),
            })
        }
        Err(error) => Err(error),
    }
}

fn unknown_subcommand_error<'a>(
    command_name: &str,
    attempted_path: Vec<String>,
    node: &SubcommandNode,
) -> Result<InvocationSelection<'a>, BindError> {
    match node
        .default_behavior
        .unwrap_or(DefaultSubcommandBehavior::RejectUnknown)
    {
        DefaultSubcommandBehavior::RejectUnknown
        | DefaultSubcommandBehavior::ResidualUnknownSubcommand => {
            Err(BindError::UnknownSubcommand {
                command_name: command_name.to_string(),
                attempted_path,
            })
        }
    }
}

fn select_form_from_forms<'a>(
    command_name: &str,
    forms: &'a [Form],
    shape: &InvocationShape,
) -> Result<&'a Form, BindError> {
    resolve_matched_forms(
        command_name,
        forms.iter().filter(|form| form_matches(form, shape)),
    )
}

fn select_form_for_scope<'a>(
    command_name: &str,
    forms: &'a [Form],
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    consumed: &[bool],
    modifiers: &[SelectedModifier<'a>],
    subcommand_path: &[String],
    options: Option<&crate::ScopedOptions>,
    matching: OptionMatchingPolicy,
    ordinary_native_lookup: bool,
) -> Result<&'a Form, BindError> {
    let needs_exact_count = forms.iter().any(|form| {
        selector_needs_exact_count(&form.selector)
            || selector_needs_exact_count(&form.remaining_selector)
    });
    let mut shape = shape_for_scope_with_consumed(
        projection,
        scope,
        consumed,
        modifiers,
        subcommand_path,
        options,
        matching,
        needs_exact_count,
    );
    shape.ordinary_native_lookup = ordinary_native_lookup;
    if shape
        .argument_templates
        .values()
        .any(|s| s.fields != crate::ArgumentFieldCount::ExactlyOne)
    {
        return Err(BindError::IndeterminateDispatch {
            command_name: command_name.to_owned(),
            reason: "native template batch has unresolved argv width".into(),
        });
    }
    for form in forms {
        populate_argument_selector(&form.selector, projection, &mut shape);
    }
    let unresolved = || BindError::IndeterminateDispatch {
        command_name: command_name.to_owned(),
        reason: "runtime argv content cannot determine the invocation form".into(),
    };
    let mut matched_forms = Vec::new();
    for form in forms {
        if !scoped_selector_certainty(&form.selector, &shape).ok_or_else(unresolved)? {
            continue;
        }
        let preview = preview_form_consumption(
            form, projection, scope, consumed, modifiers, options, matching,
        );
        let mut remaining_shape = shape_for_scope_with_consumed(
            projection,
            scope,
            &preview.consumed,
            modifiers,
            subcommand_path,
            options,
            matching,
            needs_exact_count,
        );
        populate_argument_selector(&form.remaining_selector, projection, &mut remaining_shape);
        remaining_shape.ordinary_native_lookup = shape.ordinary_native_lookup;
        if scoped_selector_certainty(&form.remaining_selector, &remaining_shape)
            .ok_or_else(unresolved)?
        {
            matched_forms.push(form);
        }
    }
    resolve_matched_forms(command_name, matched_forms)
}

fn selector_needs_exact_count(selector: &SelectorExpr) -> bool {
    match selector {
        SelectorExpr::All(items) | SelectorExpr::Any(items) => {
            items.iter().any(selector_needs_exact_count)
        }
        SelectorExpr::Not(item) => selector_needs_exact_count(item),
        SelectorExpr::Predicate(SelectorPredicate::ExactPositionalCount(_)) => true,
        _ => false,
    }
}

fn populate_argument_selector(
    selector: &SelectorExpr,
    projection: &ProjectedInvocation,
    shape: &mut InvocationShape,
) {
    match selector {
        SelectorExpr::All(items) | SelectorExpr::Any(items) => {
            for item in items {
                populate_argument_selector(item, projection, shape);
            }
        }
        SelectorExpr::Not(item) => populate_argument_selector(item, projection, shape),
        SelectorExpr::Predicate(SelectorPredicate::HasSyntaxToken(kind, value)) => {
            if projection.args.iter().any(|arg| {
                !arg.quoted
                    && !arg.runtime_data
                    && arg.implicit_input_source.is_none()
                    && arg.node_kind == *kind
                    && arg.text == *value
            }) {
                shape.syntax_tokens.insert((kind.clone(), value.clone()));
            }
        }
        SelectorExpr::Predicate(SelectorPredicate::ExactArgumentCount(_)) => {
            shape.exact_argument_count = projection
                .args
                .iter()
                .all(|arg| crate::argument_structure(arg).fields == crate::ArgumentFieldCount::ExactlyOne)
                .then_some(projection.args.len());
        }
        SelectorExpr::Predicate(SelectorPredicate::HasArgumentAtMatching(index, _)) => {
            if shape.argument_values.contains_key(index) {
                return;
            }
            let Some(arg) = projection.args.get(*index) else {
                return;
            };
            if arg.implicit_input_source.is_some() || arg.runtime_argument_domain.is_some() {
                return;
            }
            let (value, complete) = if arg.runtime_data {
                // Already materialized argv is data, not shell source. Do not
                // decode quotes, dollar signs or backslashes a second time.
                (arg.text.clone(), true)
            } else {
                crate::value_projection::decode_argument_prefix(
                    &arg.text,
                    arg.quoted,
                    &arg.node_kind,
                )
            };
            if complete {
                // An empty argv word is known data, not a missing argument.
                shape.argument_values.insert(*index, value);
            }
        }
        SelectorExpr::Predicate(_) => {}
    }
}

fn resolve_matched_forms<'a>(
    command_name: &str,
    matched_forms: impl IntoIterator<Item = &'a Form>,
) -> Result<&'a Form, BindError> {
    let matched_forms: Vec<&Form> = matched_forms.into_iter().collect();

    if matched_forms.is_empty() {
        return Err(BindError::NoFormMatched {
            command_name: command_name.to_string(),
        });
    }

    if matched_forms.len() > 1 {
        return Err(BindError::MultipleFormsMatched {
            command_name: command_name.to_string(),
            form_ids: matched_forms
                .iter()
                .map(|form| form.id.as_str().to_string())
                .collect(),
        });
    }

    Ok(matched_forms[0])
}

fn match_leading_root_modifiers<'a>(
    modifiers: &'a [Modifier],
    projection: &ProjectedInvocation,
    root_scope: ArgumentScope,
    subcommands: &SubcommandTree,
    matching: OptionMatchingPolicy,
) -> Vec<SelectedModifier<'a>> {
    let mut selected = match_root_flag_only_modifiers(modifiers, projection, root_scope, matching);
    let mut consumed = vec![false; projection.args.len()];

    loop {
        let first_positional = next_unconsumed_positional_from(projection, &consumed, 0);
        if first_positional
            .is_some_and(|(_, text)| find_subcommand_node(&subcommands.roots, text).is_some())
        {
            break;
        }

        let leading_end = first_positional
            .map(|(index, _)| index)
            .unwrap_or(projection.args.len());
        let leading_scope = ArgumentScope::new(root_scope.start_index, leading_end);
        if leading_scope.start_index >= leading_scope.end_index {
            break;
        }

        let mut next = match_leading_parameterized_modifiers(
            modifiers,
            projection,
            leading_scope,
            &consumed,
            &selected,
            matching,
        );
        if next.is_empty() {
            break;
        }

        for modifier in &mut next {
            modifier.scope = root_scope;
        }

        let before = consumed.clone();
        let mut scan_state = BindingState::with_modifier_context(projection, &next);
        scan_state.consumed = consumed;
        consume_selected_modifiers_for_scanning(&next, &mut scan_state);
        consume_flag_only_modifiers_for_binding(&next, &mut scan_state);
        consumed = scan_state.consumed;
        selected.extend(next);

        if consumed == before {
            break;
        }
    }

    selected
}

fn match_root_flag_only_modifiers<'a>(
    modifiers: &'a [Modifier],
    projection: &ProjectedInvocation,
    root_scope: ArgumentScope,
    matching: OptionMatchingPolicy,
) -> Vec<SelectedModifier<'a>> {
    let declared_short_flags = declared_short_modifier_flags(modifiers);
    let short_flags_allowing_attached_operands = short_flags_allowing_attached_operands(modifiers);
    let candidates: Vec<&Modifier> = modifiers
        .iter()
        .filter(|modifier| modifier.parameters.is_empty())
        .filter(|modifier| {
            modifier_matches_in_scope(
                modifier,
                projection,
                root_scope,
                None,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        })
        .collect();

    filter_modifier_candidates_by_constraints(
        candidates,
        |flag_name| {
            constraint_flag_matches_in_scope(
                projection,
                root_scope,
                None,
                flag_name,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        },
        &[],
    )
    .into_iter()
    .map(|modifier| SelectedModifier {
        option_matching: matching,
        modifier,
        scope: root_scope,
        option_flag_indices: None,
        option_flag_occurrences: None,
    })
    .collect()
}

fn match_leading_parameterized_modifiers<'a>(
    modifiers: &'a [Modifier],
    projection: &ProjectedInvocation,
    leading_scope: ArgumentScope,
    consumed: &[bool],
    preselected_modifiers: &[SelectedModifier<'_>],
    matching: OptionMatchingPolicy,
) -> Vec<SelectedModifier<'a>> {
    let declared_short_flags = declared_short_modifier_flags(modifiers);
    let short_flags_allowing_attached_operands = short_flags_allowing_attached_operands(modifiers);
    let preselected_modifier_ids: Vec<_> = preselected_modifiers
        .iter()
        .map(|selected| selected.modifier.id.clone())
        .collect();

    let candidates: Vec<&Modifier> = modifiers
        .iter()
        .filter(|modifier| !modifier.parameters.is_empty())
        .filter(|modifier| {
            modifier_matches_in_scope(
                modifier,
                projection,
                leading_scope,
                Some(consumed),
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        })
        .collect();

    filter_modifier_candidates_by_constraints(
        candidates,
        |flag_name| {
            constraint_flag_matches_in_scope(
                projection,
                leading_scope,
                Some(consumed),
                flag_name,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        },
        &preselected_modifier_ids,
    )
    .into_iter()
    .map(|modifier| SelectedModifier {
        option_matching: matching,
        modifier,
        scope: leading_scope,
        option_flag_indices: None,
        option_flag_occurrences: None,
    })
    .collect()
}

fn match_scoped_modifiers<'a>(
    modifiers: &'a [Modifier],
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    consumed: Option<&[bool]>,
    preselected_modifiers: &[SelectedModifier<'_>],
    matching: OptionMatchingPolicy,
) -> Vec<SelectedModifier<'a>> {
    let declared_short_flags = declared_short_modifier_flags(modifiers);
    let short_flags_allowing_attached_operands = short_flags_allowing_attached_operands(modifiers);
    let preselected_modifier_ids: Vec<_> = preselected_modifiers
        .iter()
        .map(|selected| selected.modifier.id.clone())
        .collect();

    let candidates: Vec<&Modifier> = modifiers
        .iter()
        .filter(|modifier| {
            modifier_matches_in_scope(
                modifier,
                projection,
                scope,
                consumed,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        })
        .collect();

    filter_modifier_candidates_by_constraints(
        candidates,
        |flag_name| {
            constraint_flag_matches_in_scope(
                projection,
                scope,
                consumed,
                flag_name,
                &declared_short_flags,
                &short_flags_allowing_attached_operands,
                matching,
            )
        },
        &preselected_modifier_ids,
    )
    .into_iter()
    .map(|modifier| SelectedModifier {
        option_matching: matching,
        modifier,
        scope,
        option_flag_indices: None,
        option_flag_occurrences: None,
    })
    .collect()
}

fn consume_selected_modifiers_for_scanning(
    modifiers: &[SelectedModifier<'_>],
    state: &mut BindingState<'_, '_>,
) {
    for selected_modifier in modifiers {
        for parameter in &selected_modifier.modifier.parameters {
            let target = ParameterTarget {
                parameter,
                modifier: Some(selected_modifier.modifier),
                scope: selected_modifier.scope,
                option_matching: selected_modifier.option_matching,
            };

            let _ = state.bind_parameter_values(&target);
        }
    }
}

fn consume_flag_only_modifiers_for_binding(
    modifiers: &[SelectedModifier<'_>],
    state: &mut BindingState<'_, '_>,
) {
    for selected_modifier in modifiers {
        if !selected_modifier.modifier.parameters.is_empty() {
            // A modifier may declare different arities for different aliases.
            // Only consume scanner-owned, parameterless names here; leave
            // every operand-taking occurrence to its parameter binding.
            if let Some(occurrences) = &selected_modifier.option_flag_occurrences {
                for (index, flag) in occurrences {
                    let takes_operand = selected_modifier.parameters.iter().any(|parameter| {
                        match &parameter.binding {
                            BindingSpec::FollowingMatchedFlag { .. } => true,
                            BindingSpec::FollowingFlag { flag_name, .. } => flag_name == flag,
                            _ => false,
                        }
                    });
                    if !takes_operand {
                        state.consumed[*index] = true;
                    }
                }
            }
            continue;
        }

        state.consume_modifier_flags(
            selected_modifier.modifier,
            selected_modifier.scope,
            selected_modifier.option_matching,
        );
    }
}

fn shape_for_scope_with_consumed<'a>(
    projection: &'a ProjectedInvocation,
    scope: ArgumentScope,
    consumed: &[bool],
    modifiers: &[SelectedModifier<'_>],
    subcommand_path: &[String],
    options: Option<&crate::ScopedOptions>,
    matching: OptionMatchingPolicy,
    needs_exact_count: bool,
) -> InvocationShape {
    shape_for_scope_internal(
        projection,
        scope,
        Some(consumed),
        modifiers,
        subcommand_path,
        options,
        matching,
        needs_exact_count,
    )
}

fn shape_for_scope_internal<'a>(
    projection: &'a ProjectedInvocation,
    scope: ArgumentScope,
    consumed: Option<&[bool]>,
    modifiers: &[SelectedModifier<'_>],
    subcommand_path: &[String],
    options: Option<&crate::ScopedOptions>,
    matching: OptionMatchingPolicy,
    needs_exact_count: bool,
) -> InvocationShape {
    let mut shape = InvocationShape::new().with_subcommand_path(subcommand_path.to_vec());
    shape.exact_positional_count = needs_exact_count.then_some(0);
    shape.option_matching = matching;

    for modifier in modifiers {
        shape.matched_modifiers.push(modifier.modifier.id.clone());
    }
    populate_modifier_parameters_for_shape(projection, modifiers, options, &mut shape);

    let mut before_dashdash = true;
    let mut previous_positional = None;
    if let Some(options) = options {
        shape.contiguous_positionals = !options.ownership_unresolved && options.error.is_none();
        shape.option_matching = OptionMatchingPolicy::ExactNames;
        // Selectors describe option presence, not the scanner's consumption
        // order. Operands have already been excluded by the ownership scan.
        shape.flags = options.flags.iter().map(|(_, flag)| flag.clone()).collect();
        shape.has_dashdash = options.terminator.is_some();
        shape.options_before_positionals = options.ownership_is_leading();
    }
    for (index, arg) in args_in_scope(projection, scope) {
        let native_template = arg.runtime_argument_domain.as_ref()
            .is_some_and(caushell_types::RuntimeArgumentDomain::is_spelling_template)
        .then(|| crate::argument_structure(arg));
        if let Some(structure) = &native_template {
            shape.argument_templates.insert(index, structure.clone());
        }
        if options.is_some_and(|options| options.terminator == Some(index)) {
            before_dashdash = false;
        }
        // The projector's original `--` classification may itself be an
        // option operand. Explicit ownership is authoritative for this prefix.
        if options.is_some_and(|options| !options.is_positional(index)) {
            continue;
        }
        if consumed.is_some_and(|consumed| consumed[index]) {
            continue;
        }

        if options.is_some() {
            // After the option prefix every token is argv data, even `--`.
            shape.contiguous_positionals &= previous_positional.is_none_or(|previous| index == previous + 1);
            previous_positional = Some(index);
            shape.observe_positional_width(arg);
            if let Some(structure) = native_template {
                shape
                    .positional_templates
                    .insert(shape.positional_args.len(), structure);
            }
            shape.positional_args.push(arg.text.clone());
            if before_dashdash {
                shape.positional_args_before_dashdash.push(arg.text.clone());
            }
            continue;
        }

        match arg.kind {
            ProjectedArgKind::Flag => shape.flags.push(FlagName::new(arg.text.clone())),
            ProjectedArgKind::Positional => {
                shape.observe_positional_width(arg);
                if let Some(structure) = native_template {
                    shape
                        .positional_templates
                        .insert(shape.positional_args.len(), structure);
                }
                shape.positional_args.push(arg.text.clone());
                if before_dashdash {
                    shape.positional_args_before_dashdash.push(arg.text.clone());
                }
            }
            ProjectedArgKind::DashDash => {
                shape.has_dashdash = true;
                before_dashdash = false;
            }
        }
    }

    shape.stdin_payload_available = projection.stdin_payload_available;
    shape.interactive_session = projection.interactive_session;
    shape
}

fn populate_modifier_parameters_for_shape(
    projection: &ProjectedInvocation,
    modifiers: &[SelectedModifier<'_>],
    options: Option<&crate::ScopedOptions>,
    shape: &mut InvocationShape,
) {
    for selected_modifier in modifiers {
        for parameter in &selected_modifier.modifier.parameters {
            let target = ParameterTarget {
                parameter,
                modifier: Some(selected_modifier.modifier),
                scope: selected_modifier.scope,
                option_matching: selected_modifier.option_matching,
            };

            let mut state = BindingState::with_modifier_context(projection, modifiers);
            state.set_option_scope(options);
            let values = state.bind_parameter_values(&target);
            for value in values {
                if matches!(
                    &value,
                    BoundValue::ImplicitInput {
                        domain: Some(domain),
                        ..
                    } if domain.is_spelling_template()
                ) {
                    shape.template_modifier_parameters.insert((
                        selected_modifier.modifier.id.clone(),
                        parameter.name.clone(),
                    ));
                }
                if let BoundValue::Argument { text, .. } = value {
                    shape
                        .matched_modifier_parameters
                        .push(MatchedModifierParameter {
                            modifier_id: selected_modifier.modifier.id.clone(),
                            parameter_name: parameter.name.clone(),
                            value: text,
                        });
                }
            }
        }
    }
}

fn args_in_scope(
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
) -> impl Iterator<Item = (usize, &crate::ProjectedArg)> {
    projection.args[scope.start_index..scope.end_index]
        .iter()
        .enumerate()
        .map(move |(offset, arg)| (scope.start_index + offset, arg))
}

fn next_unconsumed_positional_from<'a>(
    projection: &'a ProjectedInvocation,
    consumed: &[bool],
    start_index: usize,
) -> Option<(usize, &'a str)> {
    projection
        .args
        .iter()
        .enumerate()
        .skip(start_index)
        .find(|(index, arg)| !consumed[*index] && arg.kind == ProjectedArgKind::Positional)
        .map(|(index, arg)| (index, arg.text.as_str()))
}

pub(crate) fn find_subcommand_node<'a>(
    nodes: &'a [SubcommandNode],
    text: &str,
) -> Option<&'a SubcommandNode> {
    nodes
        .iter()
        .find(|node| node.name == text || node.aliases.iter().any(|alias| alias == text))
}

fn next_unconsumed_operand_from<'a>(
    projection: &'a ProjectedInvocation,
    consumed: &[bool],
    start_index: usize,
    options: Option<&crate::ScopedOptions>,
) -> Option<(usize, &'a str)> {
    if let Some(options) = options {
        projection
            .args
            .iter()
            .enumerate()
            .skip(start_index)
            .find(|(index, _)| !consumed[*index] && options.is_positional(*index))
            .map(|(index, arg)| (index, arg.text.as_str()))
    } else {
        next_unconsumed_positional_from(projection, consumed, start_index)
    }
}

struct ParameterTarget<'a> {
    option_matching: OptionMatchingPolicy,
    parameter: &'a Parameter,
    modifier: Option<&'a Modifier>,
    scope: ArgumentScope,
}

fn projection_parameter_context<'a>(
    target: &ParameterTarget<'a>,
    state: &BindingState<'_, '_>,
) -> (&'a Parameter, bool) {
    let flag_present = match &target.parameter.binding {
        BindingSpec::FollowingMatchedFlag { .. } => target.modifier.is_some(),
        BindingSpec::FollowingFlag { flag_name, .. } => state
            .bound_option_occurrences
            .iter()
            .any(|(_, name)| name == flag_name),
        _ => false,
    };
    (target.parameter, flag_present)
}

struct FormConsumptionPreview {
    consumed: Vec<bool>,
}

fn collect_parameter_targets<'a>(selection: &InvocationSelection<'a>) -> Vec<ParameterTarget<'a>> {
    let mut targets = Vec::new();

    for parameter in &selection.form.parameters {
        targets.push(ParameterTarget {
            parameter,
            modifier: None,
            scope: selection.form_scope,
            option_matching: selection.option_matching,
        });
    }

    for selected_modifier in &selection.modifiers {
        for parameter in &selected_modifier.modifier.parameters {
            targets.push(ParameterTarget {
                parameter,
                modifier: Some(selected_modifier.modifier),
                scope: selected_modifier.scope,
                option_matching: selected_modifier.option_matching,
            });
        }
    }

    targets
}

fn collect_form_parameter_targets<'a>(
    form: &'a Form,
    scope: ArgumentScope,
    matching: OptionMatchingPolicy,
) -> Vec<ParameterTarget<'a>> {
    let mut targets = Vec::new();

    for parameter in &form.parameters {
        targets.push(ParameterTarget {
            parameter,
            modifier: None,
            scope,
            option_matching: matching,
        });
    }

    targets
}

fn collect_modifier_parameter_targets<'a>(
    modifiers: &[SelectedModifier<'a>],
) -> Vec<ParameterTarget<'a>> {
    let mut targets = Vec::new();

    for selected_modifier in modifiers {
        for parameter in &selected_modifier.modifier.parameters {
            targets.push(ParameterTarget {
                parameter,
                modifier: Some(selected_modifier.modifier),
                scope: selected_modifier.scope,
                option_matching: selected_modifier.option_matching,
            });
        }
    }

    targets
}

fn preview_form_consumption<'a>(
    form: &'a Form,
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    base_consumed: &[bool],
    modifiers: &[SelectedModifier<'a>],
    options: Option<&crate::ScopedOptions>,
    matching: OptionMatchingPolicy,
) -> FormConsumptionPreview {
    let targets = collect_form_parameter_targets(form, scope, matching);
    let mut state = BindingState::with_consumed(projection, base_consumed, modifiers);
    state.set_option_scope(options);

    for target in &targets {
        if is_flag_binding(&target.parameter.binding) {
            let _ = state.bind_parameter_values(target);
        }
    }

    if options.is_some() {
        consume_flag_only_modifiers_for_binding(modifiers, &mut state);
    }

    for target in &targets {
        if !is_flag_binding(&target.parameter.binding) {
            let _ = state.bind_parameter_values(target);
        }
    }

    FormConsumptionPreview {
        consumed: state.consumed,
    }
}

/// Parse the argv grammar, not the expression's value. A producer may fail
/// (for example on overflow), in which case the output can be empty.
fn integer_infix_argv(projection: &ProjectedInvocation) -> bool {
    let args = &projection.args;
    args.len() >= 3
        && args.len() % 2 == 1
        && args.iter().enumerate().all(|(index, arg)| {
            let shape = crate::argument_structure(arg);
            let Some(word) = shape.exact_value() else {
                return false;
            };
            if index % 2 == 0 {
                let digits = word.strip_prefix('-').unwrap_or(word);
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            } else {
                matches!(word, "+" | "-" | "*" | "/" | "%")
            }
        })
}

fn form_suppresses_modifier_effects(form: &Form) -> bool {
    if form
        .extensions
        .get("caushell.form/suppress_modifier_semantics")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return true;
    }
    if let Some(explicit) = form
        .extensions
        .get("caushell.form/suppress_modifier_effects")
        .and_then(serde_json::Value::as_bool)
    {
        return explicit;
    }
    // Compatibility for existing Profiles predating the explicit declaration.
    // New native forms need not borrow a reserved help-like identifier.
    matches!(
        form.id.as_str(),
        "show_help" | "show_version" | "show_usage"
    )
}

fn modifier_effects_apply(
    selected: &SelectedModifier<'_>,
    modifiers: &[SelectedModifier<'_>],
    projection: &ProjectedInvocation,
    form: &FormId,
    parameters: &[BoundParameter],
) -> bool {
    let Some(condition) = &selected.effects_when else {
        return true;
    };
    if condition.unless_forms.contains(form) {
        return false;
    }
    if condition
        .unless_modifiers
        .iter()
        .any(|id| modifiers.iter().any(|m| m.id == *id))
    {
        return false;
    }
    if let Some((slot, matcher)) = &condition.last_parameter_not_matching {
        let last = parameters
            .iter()
            .find(|p| p.name == *slot)
            .and_then(|p| p.semantic_values().last());
        let known = last.and_then(|value| {
            crate::project_semantic_value(&crate::ValueProjection::Identity, value)
        });
        let Some(crate::SemanticValueResolution::Known(text)) = known else {
            return true;
        };
        if !owned_condition_matches(&text, matcher) {
            return true;
        }
        if condition.last_option_not_matching.is_none() {
            return false;
        }
    }
    let Some(matcher) = &condition.last_option_not_matching else {
        return true;
    };
    // Only the ownership scanner can prove that this is an option rather
    // than an operand, child argument, or data after the option terminator.
    let Some((index, flag)) = selected
        .option_flag_occurrences
        .as_ref()
        .and_then(|v| v.last())
    else {
        return true;
    };
    let Some(argument) = projection.args.get(*index) else {
        return true;
    };
    let Some(decoded) = crate::argument_regions::argv_value(argument) else {
        return true;
    };
    let word = if flag.as_str().starts_with("--")
        && decoded
            .strip_prefix(flag.as_str())
            .is_some_and(|tail| tail.starts_with('='))
    {
        decoded.as_ref()
    } else {
        flag.as_str()
    };
    !owned_condition_matches(word, matcher)
}

fn owned_condition_matches(word: &str, matcher: &crate::OptionOperandMatcher) -> bool {
    match &matcher.regex {
        Some(regex) => regex
            .regex()
            .find(word)
            .is_some_and(|m| m.start() == 0 && m.end() == word.len()),
        None => argument_matches_value_matcher(word, &matcher.matcher),
    }
}

fn emit_effects(
    effects: &[Effect],
    bound_slots: &BTreeSet<crate::SlotName>,
    bound_implicit_sources: &BTreeSet<crate::ImplicitInputSource>,
    bound: &mut BoundInvocation,
) {
    for effect in effects {
        let should_emit = match &effect.target {
            EffectTarget::ConfiguredPath(_) => true,
            EffectTarget::Slot(slot) => bound_slots.contains(slot),
            EffectTarget::ToolConventionPath(_) => true,
            EffectTarget::DerivedPath(target) => {
                let source_bound = match &target.source {
                    crate::DerivedPathSource::Slot(slot) => bound_slots.contains(slot),
                    crate::DerivedPathSource::ToolConventionRoot { .. } => true,
                };
                let root_bound = match &target.root {
                    Some(crate::DerivedPathSource::Slot(slot)) => bound_slots.contains(slot),
                    Some(crate::DerivedPathSource::ToolConventionRoot { .. }) | None => true,
                };

                source_bound && root_bound
            }
            EffectTarget::MutationScope(target) => match target {
                crate::MutationScopeTarget::RepositoryWorktree { subtree, .. } => subtree
                    .as_ref()
                    .is_none_or(|slot| bound_slots.contains(slot)),
            },
            EffectTarget::ImplicitInput(source) => bound_implicit_sources.contains(source),
            EffectTarget::Dispatch(dispatch) => match &dispatch.command {
                // An empty native job template means that input records ARE
                // programs, not that the tool no longer dispatches anything.
                // Retain the grammar for its projector even with no bound argv.
                crate::DispatchCommandSource::CommandString {
                    syntax: crate::DispatchStringSyntax::GnuParallel,
                    ..
                } => true,
                crate::DispatchCommandSource::Slot(slot)
                | crate::DispatchCommandSource::WhitespaceArgv(slot)
                | crate::DispatchCommandSource::CommandString { slot, .. } => {
                    bound_slots.contains(slot)
                }
                crate::DispatchCommandSource::Literal(_) => true,
            },
            EffectTarget::None
            | EffectTarget::NetworkListener(_)
            | EffectTarget::VariableName(_) => true,
        };

        if should_emit {
            bound.effects.push(effect.clone());
        }
    }
}

fn is_flag_binding(binding: &BindingSpec) -> bool {
    matches!(
        binding,
        BindingSpec::FollowingFlag { .. } | BindingSpec::FollowingMatchedFlag { .. }
    )
}

fn bind_parameter_target(
    target: &ParameterTarget<'_>,
    state: &mut BindingState<'_, '_>,
    residuals: &mut Vec<Residual>,
) -> Option<BoundParameter> {
    if let BindingSpec::PositionalGroups { group_size, .. } = &target.parameter.binding {
        if let Some(problem) = state.positional_group_problem(target.scope, *group_size) {
            state.binding_boundary_unresolved = true;
            residuals.push(
                Residual::new(
                    ResidualKind::AmbiguousBinding,
                    residual_surface_for_semantic(&target.parameter.semantic),
                    problem,
                )
                .for_slot(target.parameter.name.as_str()),
            );
        }
    }
    let boundary_was_unresolved = state.binding_boundary_unresolved;
    let values = state.bind_parameter_values(target);
    if !boundary_was_unresolved
        && state.binding_boundary_unresolved
        && matches!(
            target.parameter.binding,
            BindingSpec::LeadingPositionalsWhile(_)
        )
    {
        residuals.push(Residual::new(
            ResidualKind::AmbiguousBinding,
            ResidualSurface::Control,
            "leading positional prefix may expand to multiple arguments; its boundary is unresolved",
        ).for_slot(target.parameter.name.as_str()));
    }

    if values.is_empty() {
        if !target.parameter.cardinality.is_optional() {
            residuals.push(
                Residual::new(
                    residual_kind_for_semantic(&target.parameter.semantic),
                    residual_surface_for_semantic(&target.parameter.semantic),
                    format!(
                        "required parameter {} could not be bound from {}",
                        target.parameter.name.as_str(),
                        describe_binding(&target.parameter.binding, target.modifier),
                    ),
                )
                .for_slot(target.parameter.name.as_str()),
            );
        }

        return None;
    }

    if values.len() > 1 && !target.parameter.cardinality.is_variadic() {
        residuals.push(
            Residual::new(
                ResidualKind::AmbiguousBinding,
                residual_surface_for_semantic(&target.parameter.semantic),
                format!(
                    "parameter {} matched {} values from {} but is not variadic",
                    target.parameter.name.as_str(),
                    values.len(),
                    describe_binding(&target.parameter.binding, target.modifier),
                ),
            )
            .for_slot(target.parameter.name.as_str()),
        );
    }

    Some(BoundParameter {
        name: target.parameter.name.clone(),
        semantic: target.parameter.semantic.clone(),
        values,
        value_projection: target.parameter.value_projection.clone(),
        projected_values: None,
        structured_projection: None,
        structured_source: None,
        payload_generated: false,
    })
}

fn residual_kind_for_semantic(semantic: &SemanticType) -> ResidualKind {
    match semantic {
        SemanticType::Path(_) => ResidualKind::UnboundPath,
        SemanticType::Payload(_) => ResidualKind::UnboundPayload,
        SemanticType::CommandRef(_)
        | SemanticType::InProcessCodeLoad(_)
        | SemanticType::ProcessTarget(_) => ResidualKind::UnboundControlSurface,
        SemanticType::PlainValue
        | SemanticType::StructuredValue(_)
        | SemanticType::Endpoint(_)
        | SemanticType::PackageLocator(_) => ResidualKind::UnboundData,
    }
}

fn residual_surface_for_semantic(semantic: &SemanticType) -> ResidualSurface {
    match semantic {
        SemanticType::Path(_) => ResidualSurface::Path,
        SemanticType::Payload(_) => ResidualSurface::Payload,
        SemanticType::CommandRef(_)
        | SemanticType::InProcessCodeLoad(_)
        | SemanticType::ProcessTarget(_) => ResidualSurface::Control,
        SemanticType::PlainValue
        | SemanticType::StructuredValue(_)
        | SemanticType::Endpoint(_)
        | SemanticType::PackageLocator(_) => ResidualSurface::Data,
    }
}

fn describe_binding(binding: &BindingSpec, modifier: Option<&Modifier>) -> String {
    match binding {
        BindingSpec::ArgumentRegionCommand(id) => format!("command in argument region {id:?}"),
        BindingSpec::ArgumentRegionArgs(id) => format!("argv in argument region {id:?}"),
        BindingSpec::NextPositional => "next unconsumed positional argument".to_string(),
        BindingSpec::NextPositionalAfterDashDash => {
            "first positional argument after `--`".to_string()
        }
        BindingSpec::PositionalAt(index) => {
            format!("unconsumed positional argument at index {index}")
        }
        BindingSpec::PositionalGroups { group_size, member } => {
            format!("member {member} of each {group_size}-argument positional group")
        }
        BindingSpec::RemainingPositionals => {
            "remaining unconsumed positional arguments".to_string()
        }
        BindingSpec::RemainingPositionalsAfterDashDash => {
            "remaining positional arguments after `--`".to_string()
        }
        BindingSpec::RemainingPositionalsBeforeLast => {
            "remaining unconsumed positional arguments except the last one".to_string()
        }
        BindingSpec::RemainingArgs => "remaining unconsumed argv arguments".to_string(),
        BindingSpec::ArgsUntilLiteral { terminator, .. } => {
            format!("unconsumed argv arguments until literal {terminator:?}")
        }
        BindingSpec::LastPositional => "last unconsumed positional argument".to_string(),
        BindingSpec::LastPositionalBeforeLast => {
            "last unconsumed positional argument before the trailing positional".to_string()
        }
        BindingSpec::FollowingFlag { flag_name, .. } => {
            format!("value following flag {}", flag_name.as_str())
        }
        BindingSpec::FollowingMatchedFlag { .. } => {
            let modifier =
                modifier.expect("FollowingMatchedFlag should only be used by modifier parameters");
            let joined = modifier
                .matcher
                .flag_names()
                .iter()
                .map(|flag_name| flag_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");

            format!("value following matched modifier flag [{joined}]")
        }
        BindingSpec::ArgsWithPrefix(prefix) => {
            format!("argv arguments prefixed with {prefix:?}")
        }
        BindingSpec::ArgsWithPrefixBeforeDashDash(prefix) => {
            format!("argv arguments prefixed with {prefix:?} before --")
        }
        BindingSpec::LeadingPositionalsWhile(_) => {
            "leading positional arguments matching a constrained semantic pattern".to_string()
        }
        BindingSpec::PositionalsMatching(_) => {
            "unconsumed positional arguments matching a semantic pattern".to_string()
        }
        BindingSpec::PositionalsNotPrefixed { prefix, .. } => {
            format!(
                "unconsumed positionals proven not to start with {prefix:?}, or declared exact literal exceptions"
            )
        }
        BindingSpec::LeadingPositionalsBeforeModifier(modifier_id) => format!(
            "leading positional arguments before modifier {}",
            modifier_id.as_str()
        ),
    }
}

struct BindingState<'p, 'm> {
    binding_boundary_unresolved: bool,
    exact_option_words: bool,
    argument_regions: Vec<crate::BoundArgumentRegion>,
    audit_operation_semantics: bool,
    unbound_flag_operands: Vec<usize>,
    modifier_parameter_flags: Vec<ArgumentBindingSource>,
    bound_option_occurrences: Vec<(usize, FlagName)>,
    flag_operand_indices: Vec<bool>,
    projection: &'p ProjectedInvocation,
    consumed: Vec<bool>,
    declared_short_flags: BTreeSet<String>,
    short_flags_allowing_attached_operands: BTreeSet<String>,
    selected_modifiers: Vec<SelectedModifier<'m>>,
    option_flag_indices: Option<Vec<usize>>,
    option_flag_names: Option<Vec<(usize, FlagName)>>,
    option_boundary: Option<usize>,
    option_positionals: Option<Vec<usize>>,
    additional_positionals: Vec<usize>,
    option_terminator: Option<usize>,
}

impl<'p, 'm> BindingState<'p, 'm> {
    fn new(projection: &'p ProjectedInvocation) -> Self {
        Self {
            binding_boundary_unresolved: false,
            exact_option_words: false,
            argument_regions: Vec::new(),
            projection,
            audit_operation_semantics: false,
            unbound_flag_operands: Vec::new(),
            modifier_parameter_flags: Vec::new(),
            bound_option_occurrences: Vec::new(),
            flag_operand_indices: Vec::new(),
            consumed: vec![false; projection.args.len()],
            declared_short_flags: BTreeSet::new(),
            short_flags_allowing_attached_operands: BTreeSet::new(),
            selected_modifiers: Vec::new(),
            option_flag_indices: None,
            option_flag_names: None,
            option_boundary: None,
            option_positionals: None,
            additional_positionals: Vec::new(),
            option_terminator: None,
        }
    }

    fn with_consumed(
        projection: &'p ProjectedInvocation,
        consumed: &[bool],
        modifiers: &[SelectedModifier<'m>],
    ) -> Self {
        let mut state = Self {
            binding_boundary_unresolved: false,
            exact_option_words: false,
            argument_regions: Vec::new(),
            projection,
            audit_operation_semantics: false,
            unbound_flag_operands: Vec::new(),
            modifier_parameter_flags: Vec::new(),
            bound_option_occurrences: Vec::new(),
            flag_operand_indices: Vec::new(),
            consumed: consumed.to_vec(),
            declared_short_flags: BTreeSet::new(),
            short_flags_allowing_attached_operands: BTreeSet::new(),
            selected_modifiers: Vec::new(),
            option_flag_indices: None,
            option_flag_names: None,
            option_boundary: None,
            option_positionals: None,
            additional_positionals: Vec::new(),
            option_terminator: None,
        };
        state.set_modifier_context(modifiers);
        state
    }

    fn with_modifier_context(
        projection: &'p ProjectedInvocation,
        modifiers: &[SelectedModifier<'m>],
    ) -> Self {
        let mut state = Self::new(projection);
        state.set_modifier_context(modifiers);
        state
    }

    fn set_modifier_context(&mut self, modifiers: &[SelectedModifier<'m>]) {
        self.declared_short_flags = declared_short_modifier_flags_from_selected(modifiers);
        self.short_flags_allowing_attached_operands =
            short_flags_allowing_attached_operands_from_selected(modifiers);
        self.selected_modifiers = modifiers.to_vec();
    }

    fn set_option_scope(&mut self, options: Option<&crate::ScopedOptions>) {
        self.exact_option_words = options.is_some_and(|options| options.exact_argv);
        self.argument_regions = options
            .map(|options| options.argument_regions.clone())
            .unwrap_or_default();
        self.option_boundary = options.map(|options| options.scope.end_index);
        self.option_positionals = options.and_then(|options| options.positionals.clone());
        self.additional_positionals = options
            .map(|o| o.additional_positionals.clone())
            .unwrap_or_default();
        self.option_terminator = options.and_then(|options| options.terminator);
        self.option_flag_indices =
            options.map(|options| options.flags.iter().map(|(index, _)| *index).collect());
        self.option_flag_names = options.map(|options| options.flags.clone());
        if let Some(index) = options.and_then(|options| options.terminator) {
            self.consumed[index] = true;
        }
    }

    fn owned_flag_indices(&self, modifier: Option<&Modifier>) -> Option<Vec<usize>> {
        match modifier {
            Some(modifier) => self
                .selected_modifiers
                .iter()
                .find(|selected| std::ptr::eq(selected.modifier, modifier))
                .and_then(|selected| selected.option_flag_indices.clone()),
            None => self.option_flag_indices.clone(),
        }
    }

    fn is_positional(&self, index: usize) -> bool {
        if let Some(boundary) = self.option_boundary {
            index >= boundary
                || self
                    .option_positionals
                    .as_ref()
                    .is_some_and(|indices| indices.binary_search(&index).is_ok())
        } else {
            self.projection.args[index].kind == ProjectedArgKind::Positional
        }
    }

    fn positional_separator(&self, scope: ArgumentScope) -> Option<usize> {
        if self.option_boundary.is_some() {
            self.option_terminator
                .filter(|index| *index >= scope.start_index && *index < scope.end_index)
        } else {
            (scope.start_index..scope.end_index).find(|index| {
                !self.consumed[*index]
                    && self.projection.args[*index].kind == ProjectedArgKind::DashDash
            })
        }
    }

    fn bind_parameter_values(&mut self, target: &ParameterTarget<'_>) -> Vec<BoundValue> {
        let value_constraints = &target.parameter.value_constraints;
        // Scoped ownership permits multiple semantic views of one operand.
        // Consumption excludes it from positionals, not other declared views.
        let prior = (is_flag_binding(&target.parameter.binding)
            && self.owned_flag_indices(target.modifier).is_some())
        .then(|| {
            (
                std::mem::replace(&mut self.consumed, vec![false; self.projection.args.len()]),
                std::mem::take(&mut self.bound_option_occurrences),
            )
        });

        let values = match &target.parameter.binding {
            BindingSpec::ArgumentRegionCommand(region) => {
                self.consume_argument_region(region, true, value_constraints)
            }
            BindingSpec::ArgumentRegionArgs(region) => {
                self.consume_argument_region(region, false, value_constraints)
            }
            BindingSpec::FollowingFlag {
                flag_name,
                operand_mode,
            } => self.consume_values_following_flags(
                std::slice::from_ref(flag_name),
                *operand_mode,
                target.scope,
                None,
                target.modifier,
                value_constraints,
                target.option_matching,
            ),
            BindingSpec::FollowingMatchedFlag { operand_mode } => {
                let modifier = target
                    .modifier
                    .expect("FollowingMatchedFlag should only be used by modifier parameters");
                self.consume_values_following_flags(
                    modifier.matcher.flag_names(),
                    *operand_mode,
                    target.scope,
                    Some(modifier),
                    Some(modifier),
                    value_constraints,
                    target.option_matching,
                )
            }
            BindingSpec::ArgsWithPrefix(prefix) => {
                self.consume_args_with_prefix(target.scope, prefix, value_constraints, false)
            }
            BindingSpec::ArgsWithPrefixBeforeDashDash(prefix) => {
                self.consume_args_with_prefix(target.scope, prefix, value_constraints, true)
            }
            BindingSpec::NextPositional => self
                .consume_next_positional(
                    target.scope,
                    PositionalBindingSource::NextPositional,
                    value_constraints,
                )
                .into_iter()
                .collect(),
            BindingSpec::NextPositionalAfterDashDash => self
                .consume_next_positional_after_dashdash(target.scope, value_constraints)
                .into_iter()
                .collect(),
            BindingSpec::PositionalAt(index) => self
                .consume_positional_at(target.scope, *index, value_constraints)
                .into_iter()
                .collect(),
            BindingSpec::PositionalGroups { group_size, member } => self.consume_positional_groups(
                target.scope,
                *group_size,
                *member,
                value_constraints,
            ),
            BindingSpec::RemainingPositionals => {
                self.consume_remaining_positionals(target.scope, value_constraints)
            }
            BindingSpec::RemainingPositionalsAfterDashDash => {
                self.consume_remaining_positionals_after_dashdash(target.scope, value_constraints)
            }
            BindingSpec::RemainingPositionalsBeforeLast => {
                self.consume_remaining_positionals_before_last(target.scope, value_constraints)
            }
            BindingSpec::RemainingArgs => {
                self.consume_remaining_args(target.scope, value_constraints)
            }
            BindingSpec::ArgsUntilLiteral {
                terminator,
                include_terminator,
            } => self.consume_args_until_literal(
                target.scope,
                terminator,
                *include_terminator,
                value_constraints,
            ),
            BindingSpec::LastPositional => self
                .consume_last_positional(
                    target.scope,
                    PositionalBindingSource::LastPositional,
                    value_constraints,
                )
                .into_iter()
                .collect(),
            BindingSpec::LastPositionalBeforeLast => self
                .consume_last_positional_before_last(target.scope, value_constraints)
                .into_iter()
                .collect(),
            BindingSpec::LeadingPositionalsWhile(matcher) => {
                self.consume_leading_positionals_while(target.scope, matcher, value_constraints)
            }
            BindingSpec::PositionalsMatching(matcher) => {
                self.consume_positionals_matching(target.scope, matcher, value_constraints)
            }
            BindingSpec::PositionalsNotPrefixed {
                prefix,
                except_literals,
            } => self.consume_positionals_not_prefixed(
                target.scope,
                prefix,
                except_literals,
                value_constraints,
            ),
            BindingSpec::LeadingPositionalsBeforeModifier(modifier_id) => self
                .consume_leading_positionals_before_modifier(
                    target.scope,
                    modifier_id,
                    value_constraints,
                ),
        };
        if let Some((consumed, mut occurrences)) = prior {
            for (current, previous) in self.consumed.iter_mut().zip(consumed) {
                *current |= previous;
            }
            for occurrence in std::mem::take(&mut self.bound_option_occurrences) {
                if !occurrences.contains(&occurrence) {
                    occurrences.push(occurrence);
                }
            }
            self.bound_option_occurrences = occurrences;
        }
        values
    }

    fn consume_argument_region(
        &mut self,
        id: &str,
        command: bool,
        constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();
        for region in &self.argument_regions {
            if region.id != id {
                continue;
            }
            self.consumed[region.start_index] = true;
            self.consumed[region.end_index] = true;
            let indices = if command {
                region.command_index..region.command_index + 1
            } else {
                region.command_index + 1..region.end_index
            };
            for index in indices {
                if self.consumed[index] {
                    continue;
                }
                self.consumed[index] = true;
                let arg = &self.projection.args[index];
                if argument_satisfies_value_constraints(&arg.text, constraints) {
                    values.push(BoundValue::argument_with_node_kind(
                        arg.text.clone(),
                        arg.quoted,
                        arg.node_kind.clone(),
                        arg.span.clone(),
                        ArgumentBindingSource::RemainingArg,
                    ));
                }
            }
        }
        values
    }

    fn consume_modifier_flags(
        &mut self,
        modifier: &Modifier,
        scope: ArgumentScope,
        matching: OptionMatchingPolicy,
    ) {
        let owned_indices = self.owned_flag_indices(Some(modifier));
        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if let Some(indices) = &owned_indices {
                if !indices.contains(&index) {
                    continue;
                }
            } else if arg.kind != ProjectedArgKind::Flag {
                continue;
            }

            let owned = self.option_flag_names.as_ref().is_some_and(|occurrences| {
                occurrences
                    .iter()
                    .any(|(i, name)| *i == index && modifier.matcher.flag_names().contains(name))
            });
            if owned
                || modifier.matcher.flag_names().iter().any(|flag_name| {
                    flag_token_matches_name(arg.text.as_str(), flag_name.as_str(), matching)
                })
            {
                self.consumed[index] = true;
            }
        }
    }

    fn consume_values_following_flags(
        &mut self,
        flag_names: &[FlagName],
        operand_mode: FlagOperandMode,
        scope: ArgumentScope,
        modifier: Option<&Modifier>,
        option_owner: Option<&Modifier>,
        value_constraints: &[ValueConstraint],
        matching: OptionMatchingPolicy,
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();
        let owned_indices = self.owned_flag_indices(option_owner);
        let owned_occurrences = match option_owner {
            Some(owner) => self
                .selected_modifiers
                .iter()
                .find(|selected| std::ptr::eq(selected.modifier, owner))
                .and_then(|selected| selected.option_flag_occurrences.clone()),
            None => self.option_flag_names.clone(),
        };
        let allow_short_attached = (modifier.is_some()
            || owned_indices.is_some()
            || matches!(
                operand_mode,
                FlagOperandMode::OptionalNextArg | FlagOperandMode::OptionalInlineOrShortAttached
            ))
            && matches!(
                operand_mode,
                FlagOperandMode::NextArg
                    | FlagOperandMode::OptionalNextArg
                    | FlagOperandMode::InlineOrShortAttached
                    | FlagOperandMode::OptionalInlineOrShortAttached
            );
        let declared_short_flags = modifier
            .map(|modifier| declared_short_modifier_flags(std::slice::from_ref(modifier)))
            .unwrap_or_default();
        let mut saw_positional = false;
        let owned = owned_occurrences
            .as_ref()
            .into_iter()
            .flatten()
            .filter(|(index, name)| {
                *index >= scope.start_index && *index < scope.end_index && flag_names.contains(name)
            })
            .map(|(index, name)| (*index, Some(name)));
        let legacy_end = if owned_occurrences.is_none() {
            scope.end_index
        } else {
            scope.start_index
        };
        let legacy = (scope.start_index..legacy_end).map(|index| (index, None));
        for (index, occurrence_name) in owned.chain(legacy) {
            // Independent operand-taking flags can share a proved short token.
            // Only reuse an occurrence certified by the scoped scanner, once.
            let unbound_owned = owned_occurrences.as_ref().is_some_and(|occurrences| {
                occurrences.iter().any(|(i, name)| {
                    *i == index
                        && flag_names.contains(name)
                        && !self.bound_option_occurrences.contains(&(*i, name.clone()))
                })
            });
            if self.consumed[index] && !unbound_owned {
                continue;
            }

            let arg = &self.projection.args[index];
            if let Some(indices) = &owned_indices {
                if !indices.contains(&index) {
                    continue;
                }
            } else {
                if arg.kind == ProjectedArgKind::Positional {
                    saw_positional = true;
                    continue;
                }
                if arg.kind != ProjectedArgKind::Flag {
                    continue;
                }
            }

            if let Some(flag_name) = occurrence_name
                && operand_mode == FlagOperandMode::NextArg
                && value_constraints.is_empty()
                && self.projection.command_name.as_deref() == Some("diff")
                && crate::native_diff_anchor(arg) == Some(flag_name.as_str())
            {
                self.consumed[index] = true;
                self.bound_option_occurrences.push((index, flag_name.clone()));
                if let Some(modifier) = modifier {
                    self.modifier_parameter_flags.push(ArgumentBindingSource::MatchedModifierFlag {
                        modifier_id: modifier.id.clone(),
                        flag_name: flag_name.clone(),
                        flag_span: arg.span.clone(),
                    });
                }
                // The option prefix is owned. Without the operand bytes, its
                // structured projection retains every applicable effect slot.
                values.push(BoundValue::ImplicitInput {
                    source: ImplicitInputSource::StdinData,
                    domain: Some(caushell_types::RuntimeArgumentDomain::TextTemplate {
                        prefix: String::new(),
                        suffix: String::new(),
                    }),
                    origin: Some(crate::BoundImplicitArgumentOrigin {
                        span: arg.span.clone(),
                        single_field: true,
                    }),
                });
                continue;
            }

            let flag_text = if self.exact_option_words {
                crate::argument_regions::argv_value(arg)
            } else {
                Some(std::borrow::Cow::Borrowed(arg.text.as_str()))
            };
            let Some(flag_text) = flag_text else {
                continue;
            };
            let Some((matched_flag_name, flag_match)) = flag_names.iter().find_map(|flag_name| {
                if occurrence_name.is_some_and(|name| name != flag_name) {
                    return None;
                }
                if self
                    .bound_option_occurrences
                    .contains(&(index, flag_name.clone()))
                {
                    return None;
                }
                let flag_match = if let Some(occurrences) = &owned_occurrences {
                    occurrences
                        .iter()
                        .any(|(i, name)| *i == index && name == flag_name)
                        .then(|| {
                            owned_flag_token_binding_match(
                                &flag_text,
                                flag_name.as_str(),
                                operand_mode,
                                matching,
                                index,
                                self.option_flag_names.as_deref().unwrap_or(occurrences),
                            )
                        })
                        .flatten()
                } else {
                    flag_token_binding_match(
                        arg.text.as_str(),
                        flag_name.as_str(),
                        allow_short_attached
                            && (!saw_positional
                                || operand_mode == FlagOperandMode::OptionalInlineOrShortAttached),
                        matches!(
                            operand_mode,
                            FlagOperandMode::InlineOrShortAttached
                                | FlagOperandMode::OptionalNextArg
                                | FlagOperandMode::OptionalInlineOrShortAttached
                        ),
                        mode_allows_inline_word_operand(operand_mode),
                        &declared_short_flags,
                        &self.declared_short_flags,
                        &self.short_flags_allowing_attached_operands,
                        true,
                        matching,
                    )
                    .or_else(|| {
                        (matching == OptionMatchingPolicy::ShortClusters
                            && modifier.is_none()
                            && short_flag_cluster_contains_name(
                                arg.text.as_str(),
                                flag_name.as_str(),
                            ))
                        .then_some(FlagTokenMatch::ClusterMember)
                    })
                };
                flag_match.map(|flag_match| (flag_name, flag_match))
            }) else {
                continue;
            };

            let binding_source = match modifier {
                Some(modifier) => ArgumentBindingSource::MatchedModifierFlag {
                    modifier_id: modifier.id.clone(),
                    flag_name: matched_flag_name.clone(),
                    flag_span: arg.span.clone(),
                },
                None => ArgumentBindingSource::FollowingFlag {
                    flag_name: matched_flag_name.clone(),
                    flag_span: arg.span.clone(),
                },
            };

            if modifier.is_some() && !self.modifier_parameter_flags.contains(&binding_source) {
                self.modifier_parameter_flags.push(binding_source.clone());
            }
            self.consumed[index] = true;
            self.bound_option_occurrences
                .push((index, matched_flag_name.clone()));

            let value_count = values.len();
            match flag_match {
                FlagTokenMatch::Exact | FlagTokenMatch::ClusterMember => {
                    // This opt-in mode accepts a bare flag but must not take
                    // the following positional, option or terminator. Missing
                    // required values are checked by parameter cardinality.
                    if matches!(
                        operand_mode,
                        FlagOperandMode::OptionalInlineOnly
                            | FlagOperandMode::OptionalWordAttached
                            | FlagOperandMode::OptionalInlineOrShortAttached
                            | FlagOperandMode::OptionalShortOctalPrefix
                    ) {
                        continue;
                    }
                    // Optional argv operands must not claim a following flag,
                    // terminator or absence. Cardinality still controls whether
                    // a missing parameter itself is permitted.
                    if operand_mode == FlagOperandMode::OptionalNextArg
                        && !self.optional_operand_available(index, scope)
                    {
                        continue;
                    }
                    if matches!(
                        operand_mode,
                        FlagOperandMode::InlineOnly
                            | FlagOperandMode::InlineOrShortAttached
                            | FlagOperandMode::WordAttached
                    ) {
                        if self.audit_operation_semantics {
                            self.unbound_flag_operands.push(index);
                        }
                        continue;
                    }

                    if operand_mode == FlagOperandMode::ZipPatternList {
                        let (end, delimiter, _) = crate::option_scope::zip_pattern_list(
                            &self.projection.args, index + 1, scope.end_index,
                        );
                        for preceding in index..end.saturating_sub(1) {
                            values.extend(self.consume_immediate_arg_after(
                                preceding, scope, binding_source.clone(), value_constraints,
                            ));
                        }
                        if delimiter {
                            self.consumed[end] = true;
                        }
                    } else if operand_mode == FlagOperandMode::ValueList {
                        let (end, _) = crate::option_scope::option_value_list(
                            &self.projection.args,
                            index + 1,
                            scope.end_index,
                            self.projection.option_prefixes,
                        );
                        for preceding in index..end.saturating_sub(1) {
                            values.extend(self.consume_immediate_arg_after(
                                preceding, scope, binding_source.clone(), value_constraints,
                            ));
                        }
                    } else if let Some(value) = self.consume_flag_operand_after(
                        index,
                        scope,
                        binding_source,
                        operand_mode,
                        value_constraints,
                    ) {
                        values.push(value);
                    }
                }
                FlagTokenMatch::LongInlineOperand(inline_operand)
                | FlagTokenMatch::ShortAttachedOperand(inline_operand) => {
                    if matches!(
                        operand_mode,
                        FlagOperandMode::SecondArg | FlagOperandMode::FirstOfTwoArgs
                    ) {
                        if self.audit_operation_semantics {
                            self.unbound_flag_operands.push(index);
                        }
                        continue;
                    }

                    if argument_satisfies_value_constraints(inline_operand, value_constraints) {
                        let mut value = BoundValue::argument_with_node_kind(
                            inline_operand.to_string(),
                            arg.quoted,
                            arg.node_kind.clone(),
                            arg.span.clone(),
                            binding_source,
                        );
                        // Scoped binding obtained this suffix from complete,
                        // decoded argv, not from raw shell source. Preserve that
                        // distinction; a dollar sign in it is not a new expansion.
                        if self.exact_option_words || arg.runtime_data {
                            value = value.with_materialization(
                                crate::BoundArgumentMaterialization::RuntimeData,
                            );
                        }
                        values.push(value);
                    }
                }
            }
            if self.audit_operation_semantics && values.len() == value_count {
                self.unbound_flag_operands.push(index);
            }
        }

        values
    }

    fn consume_flag_operand_after(
        &mut self,
        flag_index: usize,
        scope: ArgumentScope,
        binding_source: ArgumentBindingSource,
        operand_mode: FlagOperandMode,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        match operand_mode {
            FlagOperandMode::NextPositional => self.consume_immediate_positional_after(
                flag_index,
                scope,
                binding_source,
                value_constraints,
            ),
            FlagOperandMode::NextArg
            | FlagOperandMode::EqualsOrNextArg
            | FlagOperandMode::WordAttachedOrNextArg => self
                .consume_immediate_arg_after(flag_index, scope, binding_source, value_constraints),
            FlagOperandMode::OptionalNextArg => {
                if self.optional_operand_available(flag_index, scope) {
                    self.consume_immediate_arg_after(
                        flag_index,
                        scope,
                        binding_source,
                        value_constraints,
                    )
                } else {
                    None
                }
            }
            FlagOperandMode::SecondArg => self.consume_second_immediate_arg_after(
                flag_index,
                scope,
                binding_source,
                value_constraints,
            ),
            FlagOperandMode::FirstOfTwoArgs => {
                let second = flag_index.checked_add(2)?;
                if second >= scope.end_index || self.consumed[second] {
                    return None;
                }
                let value = self.consume_immediate_arg_after(
                    flag_index,
                    scope,
                    binding_source,
                    value_constraints,
                )?;
                self.consumed[second] = true;
                if self.audit_operation_semantics {
                    self.flag_operand_indices[second] = true;
                }
                Some(value)
            }
            FlagOperandMode::ValueList
            | FlagOperandMode::ZipPatternList
            | FlagOperandMode::InlineOnly
            | FlagOperandMode::WordAttached
            | FlagOperandMode::OptionalWordAttached
            | FlagOperandMode::OptionalInlineOnly
            | FlagOperandMode::OptionalInlineOrShortAttached
            | FlagOperandMode::OptionalShortOctalPrefix
            | FlagOperandMode::InlineOrShortAttached => None,
            FlagOperandMode::NextPositionalAfterDashDash => self
                .consume_positional_after_optional_dashdash(
                    flag_index,
                    scope,
                    binding_source,
                    value_constraints,
                ),
        }
    }

    fn optional_operand_available(&self, flag_index: usize, scope: ArgumentScope) -> bool {
        flag_index
            .checked_add(1)
            .filter(|index| *index < scope.end_index)
            .and_then(|index| self.projection.args.get(index).map(|arg| (index, arg)))
            .is_some_and(|(index, arg)| {
                !self.consumed[index]
                    && !self.projection.option_prefixes.is_option(&arg.text)
                    && !self.projection.option_prefixes.is_terminator(&arg.text)
            })
    }

    fn consume_immediate_arg_after(
        &mut self,
        flag_index: usize,
        scope: ArgumentScope,
        binding_source: ArgumentBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let value_index = flag_index.checked_add(1)?;
        if value_index >= scope.end_index || self.consumed[value_index] {
            return None;
        }

        let arg = self.projection.args.get(value_index)?;
        self.consumed[value_index] = true;

        if self.audit_operation_semantics {
            self.flag_operand_indices[value_index] = true;
        }

        argument_satisfies_value_constraints(arg.text.as_str(), value_constraints).then(|| {
            let value = BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                binding_source,
            );
            if arg.runtime_data {
                value.with_materialization(crate::BoundArgumentMaterialization::RuntimeData)
            } else {
                value
            }
        })
    }

    fn consume_second_immediate_arg_after(
        &mut self,
        flag_index: usize,
        scope: ArgumentScope,
        binding_source: ArgumentBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let skipped_index = flag_index.checked_add(1)?;
        let value_index = flag_index.checked_add(2)?;

        if value_index >= scope.end_index {
            return None;
        }

        if self.consumed.get(skipped_index).copied().unwrap_or(true)
            || self.consumed.get(value_index).copied().unwrap_or(true)
        {
            return None;
        }

        self.consumed[skipped_index] = true;
        let arg = self.projection.args.get(value_index)?;
        self.consumed[value_index] = true;

        if self.audit_operation_semantics {
            self.flag_operand_indices[skipped_index] = true;
            self.flag_operand_indices[value_index] = true;
        }

        argument_satisfies_value_constraints(arg.text.as_str(), value_constraints).then(|| {
            BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                binding_source,
            )
        })
    }

    fn consume_immediate_positional_after(
        &mut self,
        flag_index: usize,
        scope: ArgumentScope,
        binding_source: ArgumentBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let value_index = flag_index.checked_add(1)?;
        if value_index >= scope.end_index {
            return None;
        }

        let arg = self.projection.args.get(value_index)?;

        if self.consumed[value_index] || !self.is_positional(value_index) {
            return None;
        }

        self.consumed[value_index] = true;
        if self.audit_operation_semantics {
            self.flag_operand_indices[value_index] = true;
        }

        argument_satisfies_value_constraints(arg.text.as_str(), value_constraints).then(|| {
            BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                binding_source,
            )
        })
    }

    fn consume_positional_after_optional_dashdash(
        &mut self,
        flag_index: usize,
        scope: ArgumentScope,
        binding_source: ArgumentBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let mut value_index = flag_index.checked_add(1)?;
        if value_index >= scope.end_index || self.consumed[value_index] {
            return None;
        }

        if self.projection.args.get(value_index)?.kind == ProjectedArgKind::DashDash {
            self.consumed[value_index] = true;
            value_index += 1;

            if value_index >= scope.end_index || self.consumed[value_index] {
                return None;
            }
        }

        let arg = self.projection.args.get(value_index)?;
        if !self.is_positional(value_index) {
            return None;
        }

        self.consumed[value_index] = true;
        if self.audit_operation_semantics {
            self.flag_operand_indices[value_index] = true;
        }

        argument_satisfies_value_constraints(arg.text.as_str(), value_constraints).then(|| {
            BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                binding_source,
            )
        })
    }

    fn consume_next_positional(
        &mut self,
        scope: ArgumentScope,
        binding_kind: PositionalBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                continue;
            }

            let value = bound_positional(arg, binding_kind);
            self.consumed[index] = true;
            return Some(value);
        }

        None
    }

    fn consume_positional_at(
        &mut self,
        scope: ArgumentScope,
        positional_index: usize,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let mut seen_positionals = 0usize;

        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if seen_positionals != positional_index {
                seen_positionals += 1;
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                return None;
            }

            let value =
                bound_positional(arg, PositionalBindingSource::PositionalAt(positional_index));
            self.consumed[index] = true;
            return Some(value);
        }

        None
    }

    fn grouped_positional_indices(&self, scope: ArgumentScope) -> Vec<usize> {
        (scope.start_index..scope.end_index)
            .filter(|&index| {
                self.is_positional(index)
                    && self.projection.args[index].kind != ProjectedArgKind::DashDash
                    && !self
                        .flag_operand_indices
                        .get(index)
                        .copied()
                        .unwrap_or(false)
            })
            .collect()
    }

    fn group_member_has_one_field(&self, scope: ArgumentScope, index: usize) -> bool {
        let arg = &self.projection.args[index];
        let structure = crate::argument_structure(arg);
        structure.fields == crate::ArgumentFieldCount::ExactlyOne
            && (!structure.may_start_with("-")
                || structure.exact_value() == Some("-")
                || self
                    .positional_separator(scope)
                    .is_some_and(|separator| index > separator))
    }

    fn positional_group_problem(&self, scope: ArgumentScope, group_size: usize) -> Option<String> {
        if !(2..=256).contains(&group_size) {
            return Some("invalid positional group size".into());
        }
        let indices = self.grouped_positional_indices(scope);
        if indices
            .iter()
            .any(|&index| !self.group_member_has_one_field(scope, index))
        {
            return Some("positional group membership is unresolved: variable-width argv or option-like tail operand".into());
        }
        (indices.len() % group_size != 0).then(|| {
            format!(
                "incomplete positional group: {} operands for groups of {group_size}",
                indices.len()
            )
        })
    }

    fn consume_positional_groups(
        &mut self,
        scope: ArgumentScope,
        group_size: usize,
        member: usize,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        if !(2..=256).contains(&group_size) || member >= group_size {
            return Vec::new();
        }
        let mut values = Vec::new();
        for (ordinal, index) in self
            .grouped_positional_indices(scope)
            .into_iter()
            .enumerate()
        {
            // An expansion can shift every later group's roles. Preserve only
            // facts before that uncertainty, never invent pair ownership.
            if !self.group_member_has_one_field(scope, index) {
                break;
            }
            if ordinal % group_size != member || self.consumed[index] {
                continue;
            }
            let arg = &self.projection.args[index];
            if !argument_satisfies_value_constraints(&arg.text, value_constraints) {
                continue;
            }
            values.push(bound_positional(
                arg,
                PositionalBindingSource::PositionalGroups { group_size, member },
            ));
            self.consumed[index] = true;
        }
        values
    }

    fn consume_remaining_positionals(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();

        while let Some(value) = self.consume_next_positional(
            scope,
            PositionalBindingSource::RemainingPositionals,
            value_constraints,
        ) {
            values.push(value);
        }

        // A bounded expansion may make a filter's original argv source a
        // positional as well. Consumption is not exclusive in that proof:
        // preserve the same source/span in both semantic roles.
        for index in std::mem::take(&mut self.additional_positionals) {
            if index < scope.start_index || index >= scope.end_index {
                self.additional_positionals.push(index);
                continue;
            }
            let arg = &self.projection.args[index];
            self.consumed[index] = true;
            if argument_satisfies_value_constraints(&arg.text, value_constraints) {
                values.push(bound_positional(
                    arg,
                    PositionalBindingSource::RemainingPositionals,
                ));
            }
        }

        values
    }

    fn consume_next_positional_after_dashdash(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let dashdash_index = self.positional_separator(scope)?;

        self.consumed[dashdash_index] = true;

        for index in dashdash_index + 1..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                continue;
            }

            let value = bound_positional(arg, PositionalBindingSource::NextPositionalAfterDashDash);
            self.consumed[index] = true;
            return Some(value);
        }

        None
    }

    fn consume_remaining_positionals_after_dashdash(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let Some(mut start_index) = self.positional_separator(scope) else {
            return Vec::new();
        };

        self.consumed[start_index] = true;
        start_index += 1;

        let mut values = Vec::new();

        for index in start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                continue;
            }

            let value = bound_positional(arg, PositionalBindingSource::RemainingPositionals);
            self.consumed[index] = true;
            values.push(value);
        }

        values
    }

    fn consume_remaining_positionals_before_last(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();

        while self.count_unconsumed_positionals(scope, value_constraints) > 1 {
            let Some(value) = self.consume_next_positional(
                scope,
                PositionalBindingSource::RemainingPositionalsBeforeLast,
                value_constraints,
            ) else {
                break;
            };

            values.push(value);
        }

        values
    }

    fn consume_leading_positionals_before_modifier(
        &mut self,
        scope: ArgumentScope,
        modifier_id: &crate::ModifierId,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let Some(boundary_index) = self.first_modifier_flag_index(scope, modifier_id) else {
            return Vec::new();
        };

        self.consume_remaining_positionals(
            ArgumentScope::new(scope.start_index, boundary_index),
            value_constraints,
        )
    }

    fn first_modifier_flag_index(
        &self,
        scope: ArgumentScope,
        modifier_id: &crate::ModifierId,
    ) -> Option<usize> {
        self.selected_modifiers
            .iter()
            .filter(|selected| selected.modifier.id == *modifier_id)
            .flat_map(|selected| {
                (scope.start_index..scope.end_index).filter_map(move |index| {
                    let arg = &self.projection.args[index];
                    (selected
                        .option_flag_indices
                        .as_ref()
                        .map_or(arg.kind == ProjectedArgKind::Flag, |indices| {
                            indices.contains(&index)
                        })
                        && selected
                            .modifier
                            .matcher
                            .flag_names()
                            .iter()
                            .any(|flag_name| {
                                flag_token_matches_name(
                                    arg.text.as_str(),
                                    flag_name.as_str(),
                                    selected.option_matching,
                                )
                            }))
                    .then_some(index)
                })
            })
            .min()
    }

    fn consume_last_positional(
        &mut self,
        scope: ArgumentScope,
        binding_kind: PositionalBindingSource,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        for index in (scope.start_index..scope.end_index).rev() {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                continue;
            }

            let value = bound_positional(arg, binding_kind);
            self.consumed[index] = true;
            return Some(value);
        }

        None
    }

    fn consume_last_positional_before_last(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Option<BoundValue> {
        let mut matched_indices = Vec::new();

        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                continue;
            }

            if !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                continue;
            }

            matched_indices.push(index);
        }

        let index = *matched_indices.get(matched_indices.len().checked_sub(2)?)?;
        let arg = &self.projection.args[index];
        self.consumed[index] = true;

        Some(bound_positional(
            arg,
            PositionalBindingSource::LastPositionalBeforeLast,
        ))
    }

    fn count_unconsumed_positionals(
        &self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> usize {
        (scope.start_index..scope.end_index)
            .filter(|index| {
                !self.consumed[*index]
                    && self.is_positional(*index)
                    && argument_satisfies_value_constraints(
                        self.projection.args[*index].text.as_str(),
                        value_constraints,
                    )
            })
            .count()
    }

    fn consume_remaining_args(
        &mut self,
        scope: ArgumentScope,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();

        // Option operands are bound before positional parameters and can occur
        // later in argv. Consumption is ownership, not a monotonic cursor:
        // every unowned argument in this scope must survive in original order.
        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            self.consumed[index] = true;

            if argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                values.push(BoundValue::argument_with_node_kind(
                    arg.text.clone(),
                    arg.quoted,
                    arg.node_kind.clone(),
                    arg.span.clone(),
                    ArgumentBindingSource::RemainingArg,
                ));
            }
        }

        values
    }

    fn consume_args_until_literal(
        &mut self,
        scope: ArgumentScope,
        terminator: &str,
        include_terminator: bool,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let start_index = self
            .consumed
            .iter()
            .enumerate()
            .take(scope.end_index)
            .skip(scope.start_index)
            .filter_map(|(index, consumed)| consumed.then_some(index + 1))
            .max()
            .unwrap_or(scope.start_index);

        let mut values = Vec::new();

        for index in start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if arg.text == terminator {
                self.consumed[index] = true;

                if include_terminator
                    && argument_satisfies_value_constraints(arg.text.as_str(), value_constraints)
                {
                    values.push(BoundValue::argument_with_node_kind(
                        arg.text.clone(),
                        arg.quoted,
                        arg.node_kind.clone(),
                        arg.span.clone(),
                        ArgumentBindingSource::RemainingArg,
                    ));
                }

                break;
            }

            self.consumed[index] = true;

            if argument_satisfies_value_constraints(arg.text.as_str(), value_constraints) {
                values.push(BoundValue::argument_with_node_kind(
                    arg.text.clone(),
                    arg.quoted,
                    arg.node_kind.clone(),
                    arg.span.clone(),
                    ArgumentBindingSource::RemainingArg,
                ));
            }
        }

        values
    }

    fn consume_leading_positionals_while(
        &mut self,
        scope: ArgumentScope,
        matcher: &ValueMatcher,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();

        for index in scope.start_index..scope.end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            if !self.is_positional(index) {
                break;
            }

            if !argument_matches_value_matcher(&arg.text, matcher)
                || !argument_satisfies_value_constraints(arg.text.as_str(), value_constraints)
            {
                break;
            }

            // This matcher classifies a native argv item, not every field
            // of an unexpanded shell word. Extra fields can end the prefix
            // and become a command or another semantic operand.
            self.binding_boundary_unresolved |=
                crate::argument_structure(arg).fields != crate::ArgumentFieldCount::ExactlyOne;

            let value = BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                ArgumentBindingSource::Positional {
                    kind: PositionalBindingSource::LeadingPositionals,
                },
            );
            self.consumed[index] = true;
            values.push(value);
        }

        values
    }

    fn consume_positionals_matching(
        &mut self,
        scope: ArgumentScope,
        matcher: &ValueMatcher,
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        // Compile once for this binding, not once per argv element. Other
        // matcher kinds retain their existing interpretation.
        let pattern = match matcher {
            ValueMatcher::RegexPattern(pattern) => Some(
                Regex::new(pattern)
                    .expect("regex patterns are validated during profile normalization"),
            ),
            _ => None,
        };
        let mut values = Vec::new();
        for index in scope.start_index..scope.end_index {
            if self.consumed[index] || !self.is_positional(index) {
                continue;
            }
            let arg = &self.projection.args[index];
            let mut value = BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                ArgumentBindingSource::Positional {
                    kind: PositionalBindingSource::MatchingPositionals,
                },
            );
            if arg.runtime_data {
                value =
                    value.with_materialization(crate::BoundArgumentMaterialization::RuntimeData);
            }
            // Match the literal semantic view, including quoted paths, but
            // retain the untouched argv and source metadata in the slot.
            // Dynamic values are not guessed from an apparent prefix.
            let Some(crate::SemanticValueResolution::Known(text)) =
                crate::project_value(&crate::ValueProjection::Identity, &value)
            else {
                continue;
            };
            let matches = pattern.as_ref().map_or_else(
                || argument_matches_value_matcher(&text, matcher),
                |pattern| pattern.is_match(&text),
            );
            if matches && argument_satisfies_value_constraints(&text, value_constraints) {
                self.consumed[index] = true;
                values.push(value);
            }
        }
        values
    }

    fn consume_positionals_not_prefixed(
        &mut self,
        scope: ArgumentScope,
        prefix: &str,
        except_literals: &[String],
        value_constraints: &[ValueConstraint],
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();
        for index in scope.start_index..scope.end_index {
            if self.consumed[index] || !self.is_positional(index) {
                continue;
            }
            let arg = &self.projection.args[index];
            // This query covers EVERY possible argv field, including bounded
            // native batches. It does not use an unknown value's placeholder
            // text, choose a representative filename, or enumerate expansions.
            let structure = crate::argument_structure(arg);
            let admitted = !structure.may_start_with(prefix)
                || structure
                    .exact_value()
                    .is_some_and(|text| except_literals.iter().any(|v| v == text));
            if !admitted
                || !value_constraints.iter().all(|constraint| match constraint {
                    ValueConstraint::ExcludeLiteral(value) => !structure.may_equal(value),
                    ValueConstraint::RequireMatch(_) => true,
                })
            {
                continue;
            }
            let mut value = BoundValue::argument_with_node_kind(
                arg.text.clone(),
                arg.quoted,
                arg.node_kind.clone(),
                arg.span.clone(),
                ArgumentBindingSource::Positional {
                    kind: PositionalBindingSource::MatchingPositionals,
                },
            );
            if arg.runtime_data {
                value =
                    value.with_materialization(crate::BoundArgumentMaterialization::RuntimeData);
            }
            // The normal runtime-source binder converts this original source
            // into ImplicitInput with its unchanged domain and field width.
            self.consumed[index] = true;
            values.push(value);
        }
        values
    }

    fn consume_args_with_prefix(
        &mut self,
        scope: ArgumentScope,
        prefix: &str,
        value_constraints: &[ValueConstraint],
        before_dash_dash: bool,
    ) -> Vec<BoundValue> {
        let mut values = Vec::new();

        let end_index = if before_dash_dash {
            self.option_terminator
                .filter(|index| *index >= scope.start_index && *index < scope.end_index)
                .or_else(|| {
                    (scope.start_index..scope.end_index).find(|index| {
                        // A prior declared option may consume a literal -- as
                        // its value. Only a still-unconsumed marker terminates
                        // this binding; a later marker may be positional in
                        // the parser projection but remains the CLI boundary.
                        !self.consumed[*index]
                            && self
                                .projection
                                .option_prefixes
                                .is_terminator(&self.projection.args[*index].text)
                    })
                })
                .unwrap_or(scope.end_index)
        } else {
            scope.end_index
        };
        for index in scope.start_index..end_index {
            if self.consumed[index] {
                continue;
            }

            let arg = &self.projection.args[index];
            let Some(stripped) = arg.text.strip_prefix(prefix) else {
                continue;
            };

            self.consumed[index] = true;

            if argument_satisfies_value_constraints(stripped, value_constraints) {
                values.push(BoundValue::argument_with_node_kind(
                    stripped.to_string(),
                    arg.quoted,
                    arg.node_kind.clone(),
                    arg.span.clone(),
                    ArgumentBindingSource::ArgumentPrefix {
                        prefix: prefix.to_string(),
                    },
                ));
                if self.audit_operation_semantics {
                    self.flag_operand_indices[index] = true;
                }
            } else if self.audit_operation_semantics {
                self.unbound_flag_operands.push(index);
            }
        }

        values
    }
}

fn bound_positional(arg: &crate::ProjectedArg, kind: PositionalBindingSource) -> BoundValue {
    let value = BoundValue::argument_with_node_kind(
        arg.text.clone(),
        arg.quoted,
        arg.node_kind.clone(),
        arg.span.clone(),
        ArgumentBindingSource::Positional { kind },
    );
    if arg.runtime_data && arg.implicit_input_source.is_none() {
        value.with_materialization(crate::BoundArgumentMaterialization::RuntimeData)
    } else {
        value
    }
}

fn argument_satisfies_value_constraints(text: &str, value_constraints: &[ValueConstraint]) -> bool {
    value_constraints.iter().all(|constraint| match constraint {
        ValueConstraint::ExcludeLiteral(value) => text != value,
        // RequireMatch audits decoded bound values, without filtering effects.
        ValueConstraint::RequireMatch(_) => true,
    })
}

fn form_matches(form: &Form, shape: &InvocationShape) -> bool {
    scoped_selector_certainty(&form.selector, shape) == Some(true)
}

// A known argv boundary does not prove the value-dependent native operation.
// Keep the legacy exact-shape path allocation-free when no text template exists.
fn scoped_selector_certainty(selector: &SelectorExpr, shape: &InvocationShape) -> Option<bool> {
    if shape.argument_templates.is_empty()
        && shape.positional_templates.is_empty()
        && shape.template_modifier_parameters.is_empty()
    {
        return Some(selector_matches(selector, shape));
    }
    match selector {
        SelectorExpr::All(items) => {
            let mut unknown = false;
            for item in items {
                match scoped_selector_certainty(item, shape) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    _ => {}
                }
            }
            (!unknown).then_some(true)
        }
        SelectorExpr::Any(items) => {
            let mut unknown = false;
            for item in items {
                match scoped_selector_certainty(item, shape) {
                    Some(true) => return Some(true),
                    None => unknown = true,
                    _ => {}
                }
            }
            (!unknown).then_some(false)
        }
        SelectorExpr::Not(item) => scoped_selector_certainty(item, shape).map(|v| !v),
        SelectorExpr::Predicate(predicate) => match predicate {
            SelectorPredicate::HasArgumentAtMatching(index, matcher) => {
                shape.argument_templates.get(index).map_or_else(
                    || Some(predicate_matches(predicate, shape)),
                    |s| crate::runtime_matcher::matches(s, matcher),
                )
            }
            SelectorPredicate::HasPositionalAtMatching(index, matcher) => {
                positional_match_certainty(shape, *index, matcher)
            }
            SelectorPredicate::HasPositionalAtOrAfterMatching(index, matcher) => {
                let mut unknown = false;
                for index in *index..shape.positional_args.len() {
                    match positional_match_certainty(shape, index, matcher) {
                        Some(true) => return Some(true),
                        None => unknown = true,
                        _ => {}
                    }
                }
                (!unknown).then_some(false)
            }
            SelectorPredicate::LastPositionalMatches(matcher) => shape
                .positional_args
                .len()
                .checked_sub(1)
                .map_or(Some(false), |i| {
                    positional_match_certainty(shape, i, matcher)
                }),
            SelectorPredicate::HasPositionalAfterLeadingMatcher(matcher)
            | SelectorPredicate::NoPositionalAfterLeadingMatcher(matcher) => {
                let mut after = false;
                for index in 0..shape.positional_args.len() {
                    if !positional_match_certainty(shape, index, matcher)? {
                        after = true;
                        break;
                    }
                }
                Some(
                    if matches!(
                        predicate,
                        SelectorPredicate::NoPositionalAfterLeadingMatcher(_)
                    ) {
                        !after
                    } else {
                        after
                    },
                )
            }
            SelectorPredicate::HasModifierParameterMatching(modifier, parameter, ..)
                if shape
                    .template_modifier_parameters
                    .contains(&(modifier.clone(), parameter.clone())) =>
            {
                None
            }
            _ => Some(predicate_matches(predicate, shape)),
        },
    }
}

fn positional_match_certainty(
    shape: &InvocationShape,
    index: usize,
    matcher: &ValueMatcher,
) -> Option<bool> {
    if let Some(structure) = shape.positional_templates.get(&index) {
        crate::runtime_matcher::matches(structure, matcher)
    } else {
        Some(
            shape
                .positional_args
                .get(index)
                .is_some_and(|text| argument_matches_value_matcher(text, matcher)),
        )
    }
}

fn selector_matches(selector: &SelectorExpr, shape: &InvocationShape) -> bool {
    match selector {
        SelectorExpr::All(items) => items.iter().all(|item| selector_matches(item, shape)),
        SelectorExpr::Any(items) => items.iter().any(|item| selector_matches(item, shape)),
        SelectorExpr::Not(item) => !selector_matches(item, shape),
        SelectorExpr::Predicate(predicate) => predicate_matches(predicate, shape),
    }
}

fn predicate_matches(predicate: &SelectorPredicate, shape: &InvocationShape) -> bool {
    match predicate {
        SelectorPredicate::HasSyntaxToken(kind, value) => {
            shape.syntax_tokens.contains(&(kind.clone(), value.clone()))
        }
        SelectorPredicate::HasFlag(flag_name) => shape.has_flag(flag_name.as_str()),
        SelectorPredicate::HasFlagAtLeast(flag_name, count) => {
            shape.flag_count(flag_name.as_str()) >= *count
        }
        SelectorPredicate::LacksFlag(flag_name) => !shape.has_flag(flag_name.as_str()),
        SelectorPredicate::HasModifier(modifier_id) => shape.has_modifier(modifier_id.as_str()),
        SelectorPredicate::HasModifierParameterMatching(modifier_id, parameter_name, matcher, last) => {
            shape.has_modifier_parameter_matching(
                modifier_id.as_str(),
                parameter_name.as_str(),
                matcher,
                *last,
            )
        }
        SelectorPredicate::HasArgumentAtMatching(index, matcher) => shape
            .argument_values
            .get(index)
            .is_some_and(|value| argument_matches_value_matcher(value, matcher)),
        SelectorPredicate::HasPositionalAt(index) => shape.has_positional_at(*index),
        SelectorPredicate::ExactArgumentCount(count) => shape.exact_argument_count == Some(*count),
        SelectorPredicate::ExactPositionalCount(count) => {
            shape.exact_positional_count == Some(*count)
        }
        SelectorPredicate::HasPositionalBeforeDashDashAt(index) => {
            shape.positional_args_before_dashdash.get(*index).is_some()
        }
        SelectorPredicate::HasPositionalAtMatching(index, matcher) => shape
            .positional_args
            .get(*index)
            .is_some_and(|text| argument_matches_value_matcher(text, matcher)),
        SelectorPredicate::HasPositionalAtOrAfterMatching(index, matcher) => shape
            .positional_args
            .iter()
            .skip(*index)
            .any(|text| argument_matches_value_matcher(text, matcher)),
        SelectorPredicate::HasPositionalAfterLeadingMatcher(matcher) => {
            leading_positional_prefix_len(shape, matcher) < shape.positional_args.len()
        }
        SelectorPredicate::NoPositionalAfterLeadingMatcher(matcher) => {
            leading_positional_prefix_len(shape, matcher) == shape.positional_args.len()
        }
        SelectorPredicate::LastPositionalMatches(matcher) => shape
            .positional_args
            .last()
            .is_some_and(|text| argument_matches_value_matcher(text, matcher)),
        SelectorPredicate::OptionsBeforePositionals => shape.options_before_positionals,
        SelectorPredicate::ContiguousPositionals => shape.contiguous_positionals,
        SelectorPredicate::NoPositionalArgs => shape.positional_args.is_empty(),
        SelectorPredicate::NoArguments => {
            shape.positional_args.is_empty() && shape.flags.is_empty() && !shape.has_dashdash
        }
        SelectorPredicate::HasDashDash => shape.has_dashdash,
        SelectorPredicate::NoDashDash => !shape.has_dashdash,
        SelectorPredicate::StdinPayloadAvailable => shape.stdin_payload_available,
        SelectorPredicate::InteractiveSession => shape.interactive_session,
        SelectorPredicate::HasSubcommandPath(path) => shape.subcommand_path == *path,
        SelectorPredicate::HasRuntimeFeature(feature) => runtime_feature_matches(*feature, shape),
        SelectorPredicate::HasOrdinaryNativeLookup => shape.ordinary_native_lookup,
    }
}

fn modifier_matches(modifier: &Modifier, shape: &InvocationShape) -> bool {
    matcher_matches(&modifier.matcher, shape)
}

fn filter_modifier_candidates_by_constraints<'a, F>(
    candidates: Vec<&'a Modifier>,
    has_flag: F,
    preselected_modifier_ids: &[crate::ModifierId],
) -> Vec<&'a Modifier>
where
    F: Fn(&str) -> bool,
{
    let preselected_ids: BTreeSet<&str> = preselected_modifier_ids
        .iter()
        .map(|modifier_id| modifier_id.as_str())
        .collect();
    let mut retained = candidates;

    loop {
        let active_ids: BTreeSet<&str> = preselected_ids
            .iter()
            .copied()
            .chain(retained.iter().map(|modifier| modifier.id.as_str()))
            .collect();
        let retained_len = retained.len();
        let next: Vec<&Modifier> = retained
            .into_iter()
            .filter(|modifier| modifier_constraints_satisfied(modifier, &active_ids, &has_flag))
            .collect();

        if next.len() == retained_len {
            return next;
        }

        retained = next;
    }
}

fn modifier_constraints_satisfied<F>(
    modifier: &Modifier,
    active_ids: &BTreeSet<&str>,
    has_flag: &F,
) -> bool
where
    F: Fn(&str) -> bool,
{
    modifier
        .constraints
        .iter()
        .all(|constraint| match constraint {
            crate::ModifierConstraint::MutuallyExclusiveWith(other) => {
                !active_ids.contains(other.as_str())
            }
            crate::ModifierConstraint::RequiresModifier(other) => {
                active_ids.contains(other.as_str())
            }
            crate::ModifierConstraint::RequiresFlag(flag_name) => has_flag(flag_name.as_str()),
        })
}

fn modifier_matches_in_scope(
    modifier: &Modifier,
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    consumed: Option<&[bool]>,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    matching: OptionMatchingPolicy,
) -> bool {
    let flags = modifier.matcher.flag_names();
    let allow_short_attached = modifier_allows_short_attached(modifier);
    let allow_ambiguous_short_attached = modifier_uses_inline_or_short_attached(modifier);
    let allow_inline_long_operand = modifier_allows_inline_long_operand(modifier);
    let allow_inline_word_operand = modifier.parameters.iter().any(|parameter| {
        matches!(parameter.binding,
            BindingSpec::FollowingMatchedFlag { operand_mode }
                | BindingSpec::FollowingFlag { operand_mode, .. }
                if mode_allows_inline_word_operand(operand_mode))
    });

    !flags.is_empty()
        && match &modifier.matcher {
            ModifierMatcher::AnyFlag(_) => flags.iter().any(|flag_name| {
                modifier_flag_matches_in_scope(
                    projection,
                    scope,
                    consumed,
                    flag_name.as_str(),
                    allow_short_attached,
                    allow_ambiguous_short_attached,
                    allow_inline_long_operand,
                    allow_inline_word_operand,
                    declared_short_flags,
                    short_flags_allowing_attached_operands,
                    matching,
                )
            }),
            ModifierMatcher::AllFlags(_) => flags.iter().all(|flag_name| {
                modifier_flag_matches_in_scope(
                    projection,
                    scope,
                    consumed,
                    flag_name.as_str(),
                    allow_short_attached,
                    allow_ambiguous_short_attached,
                    allow_inline_long_operand,
                    allow_inline_word_operand,
                    declared_short_flags,
                    short_flags_allowing_attached_operands,
                    matching,
                )
            }),
        }
}

fn modifier_flag_matches_in_scope(
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    consumed: Option<&[bool]>,
    flag_name: &str,
    allow_short_attached: bool,
    allow_ambiguous_short_attached: bool,
    allow_inline_long_operand: bool,
    allow_inline_word_operand: bool,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    matching: OptionMatchingPolicy,
) -> bool {
    let mut saw_positional = false;

    for (index, arg) in args_in_scope(projection, scope) {
        if consumed.is_some_and(|consumed| consumed[index]) {
            continue;
        }

        match arg.kind {
            ProjectedArgKind::Positional => {
                saw_positional = true;
            }
            ProjectedArgKind::Flag => {
                if modifier_flag_token_matches_name(
                    arg.text.as_str(),
                    flag_name,
                    allow_short_attached && !saw_positional,
                    allow_ambiguous_short_attached,
                    allow_inline_long_operand,
                    allow_inline_word_operand,
                    declared_short_flags,
                    short_flags_allowing_attached_operands,
                    matching,
                ) || (matching == OptionMatchingPolicy::ShortClusters
                    && short_flag_cluster_matches_flag_only_modifier(
                        arg.text.as_str(),
                        flag_name,
                        declared_short_flags,
                        short_flags_allowing_attached_operands,
                    ))
                {
                    return true;
                }
            }
            ProjectedArgKind::DashDash => {}
        }
    }

    false
}

fn constraint_flag_matches_in_scope(
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    consumed: Option<&[bool]>,
    flag_name: &str,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    matching: OptionMatchingPolicy,
) -> bool {
    for (index, arg) in args_in_scope(projection, scope) {
        if consumed.is_some_and(|consumed| consumed[index]) {
            continue;
        }

        if arg.kind != ProjectedArgKind::Flag {
            continue;
        }

        if modifier_flag_token_matches_name(
            arg.text.as_str(),
            flag_name,
            true,
            true,
            true,
            false,
            declared_short_flags,
            short_flags_allowing_attached_operands,
            matching,
        ) || (matching == OptionMatchingPolicy::ShortClusters
            && short_flag_cluster_matches_flag_only_modifier(
                arg.text.as_str(),
                flag_name,
                declared_short_flags,
                short_flags_allowing_attached_operands,
            ))
        {
            return true;
        }
    }

    false
}

fn constraint_flag_matches_in_shape(
    shape: &InvocationShape,
    flag_name: &str,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
) -> bool {
    shape.flags.iter().any(|candidate| {
        if shape.exact_option_words.contains(candidate) {
            return candidate.as_str() == flag_name;
        }
        modifier_flag_token_matches_name(
            candidate.as_str(),
            flag_name,
            true,
            true,
            true,
            false,
            declared_short_flags,
            short_flags_allowing_attached_operands,
            shape.option_matching,
        ) || (shape.option_matching == OptionMatchingPolicy::ShortClusters
            && short_flag_cluster_matches_flag_only_modifier(
                candidate.as_str(),
                flag_name,
                declared_short_flags,
                short_flags_allowing_attached_operands,
            ))
    })
}

fn modifier_flag_token_matches_name(
    token_text: &str,
    flag_name: &str,
    allow_short_attached: bool,
    allow_ambiguous_short_attached: bool,
    allow_inline_long_operand: bool,
    allow_inline_word_operand: bool,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    matching: OptionMatchingPolicy,
) -> bool {
    if token_text == flag_name {
        return true;
    }

    if allow_inline_long_operand && inline_long_flag_operand(token_text, flag_name).is_some() {
        return true;
    }
    if allow_inline_word_operand && inline_word_flag_operand(token_text, flag_name).is_some() {
        return true;
    }

    allow_short_attached
        && flag_token_binding_match(
            token_text,
            flag_name,
            allow_short_attached,
            allow_ambiguous_short_attached,
            allow_inline_word_operand,
            declared_short_flags,
            declared_short_flags,
            short_flags_allowing_attached_operands,
            false,
            matching,
        )
        .is_some()
}

fn matcher_matches(matcher: &ModifierMatcher, shape: &InvocationShape) -> bool {
    let flags = matcher.flag_names();
    !flags.is_empty()
        && match matcher {
            ModifierMatcher::AnyFlag(_) => flags
                .iter()
                .any(|flag_name| shape.has_flag(flag_name.as_str())),
            ModifierMatcher::AllFlags(_) => flags
                .iter()
                .all(|flag_name| shape.has_flag(flag_name.as_str())),
        }
}

fn runtime_feature_matches(feature: RuntimeFeature, shape: &InvocationShape) -> bool {
    match feature {
        RuntimeFeature::InteractiveSession => shape.interactive_session,
        RuntimeFeature::StdinPayloadAvailable => shape.stdin_payload_available,
        RuntimeFeature::PipelineInputAvailable => false,
    }
}

fn leading_positional_prefix_len(shape: &InvocationShape, matcher: &ValueMatcher) -> usize {
    shape
        .positional_args
        .iter()
        .take_while(|text| argument_matches_value_matcher(text, matcher))
        .count()
}

pub(crate) fn argument_matches_value_matcher(text: &str, matcher: &ValueMatcher) -> bool {
    match matcher {
        ValueMatcher::BasenameContainsDot => text
            .rsplit('/')
            .next()
            .is_some_and(|basename| basename.contains('.')),
        ValueMatcher::StructuredValueContext(StructuredValueContext::AvFiltergraph) => {
            crate::av_filtergraph::data_only(text)
        }
        ValueMatcher::StructuredValueContext(StructuredValueContext::Regex) => regex_matches(text),
        ValueMatcher::StructuredValueContext(StructuredValueContext::EnvAssignment) => {
            is_env_assignment(text)
        }
        ValueMatcher::StructuredValueContext(StructuredValueContext::NumericQuantity) => {
            is_numeric_quantity(text)
        }
        ValueMatcher::StructuredValueContext(StructuredValueContext::RemoteSpec) => {
            is_remote_spec(text)
        }
        ValueMatcher::StructuredValueContext(StructuredValueContext::OwnerGroupSpec) => {
            parse_owner_group_spec(text).is_some()
        }
        ValueMatcher::StructuredValueContext(_) => false,
        ValueMatcher::Literal(value) => text == value,
        ValueMatcher::AsciiCaseInsensitiveLiterals(values) => {
            values.iter().any(|value| text.eq_ignore_ascii_case(value))
        }
        ValueMatcher::RegexPattern(pattern) => Regex::new(pattern)
            .expect("regex patterns are validated during profile normalization")
            .is_match(text),
    }
}

fn regex_matches(text: &str) -> bool {
    Regex::new(text).is_ok()
}

fn is_env_assignment(text: &str) -> bool {
    let Some((name, _value)) = text.split_once('=') else {
        return false;
    };

    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    if first != '_' && !first.is_ascii_alphabetic() {
        return false;
    }

    chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn is_numeric_quantity(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }

    let Some(first_non_digit) = text.find(|ch: char| !ch.is_ascii_digit()) else {
        return true;
    };

    if first_non_digit == 0 {
        return false;
    }

    let suffix = &text[first_non_digit..];
    matches!(
        suffix,
        "c" | "w"
            | "b"
            | "B"
            | "kB"
            | "K"
            | "KiB"
            | "MB"
            | "M"
            | "MiB"
            | "xM"
            | "GB"
            | "G"
            | "GiB"
            | "TB"
            | "T"
            | "TiB"
            | "PB"
            | "P"
            | "PiB"
            | "EB"
            | "E"
            | "EiB"
            | "ZB"
            | "Z"
            | "ZiB"
            | "YB"
            | "Y"
            | "YiB"
            | "RB"
            | "R"
            | "QB"
            | "Q"
    )
}

fn is_remote_spec(text: &str) -> bool {
    if text.starts_with("rsync://") {
        return true;
    }

    if let Some((prefix, _suffix)) = text.split_once("::") {
        return remote_spec_prefix_is_host_like(prefix);
    }

    if let Some((prefix, _suffix)) = text.split_once(':') {
        return remote_spec_prefix_is_host_like(prefix);
    }

    false
}

fn remote_spec_prefix_is_host_like(prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }

    if prefix == "." || prefix == ".." {
        return false;
    }

    if prefix.starts_with('/') || prefix.starts_with("./") || prefix.starts_with("../") {
        return false;
    }

    if prefix.contains('/') {
        return false;
    }

    true
}

fn flag_token_matches_name(
    token_text: &str,
    flag_name: &str,
    matching: OptionMatchingPolicy,
) -> bool {
    token_text == flag_name
        || inline_long_flag_operand(token_text, flag_name).is_some()
        || (matching == OptionMatchingPolicy::ShortClusters
            && short_flag_cluster_contains_name(token_text, flag_name))
}

fn short_flag_cluster_contains_name(token_text: &str, flag_name: &str) -> bool {
    let Some(flag_char) = short_flag_char(flag_name) else {
        return false;
    };

    let Some(cluster_text) = same_prefix_short_cluster(token_text, flag_name) else {
        return false;
    };

    if cluster_text.len() <= 1 || !cluster_text.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return false;
    }

    cluster_text.chars().any(|candidate| candidate == flag_char)
}

fn flag_token_binding_match<'a>(
    token_text: &'a str,
    flag_name: &str,
    allow_short_attached: bool,
    allow_ambiguous_short_attached: bool,
    allow_inline_word_operand: bool,
    declared_short_flags: &BTreeSet<String>,
    all_declared_short_flags: &BTreeSet<String>,
    all_short_flags_allowing_attached_operands: &BTreeSet<String>,
    allow_unknown_prefix_flags: bool,
    matching: OptionMatchingPolicy,
) -> Option<FlagTokenMatch<'a>> {
    if token_text == flag_name {
        return Some(FlagTokenMatch::Exact);
    }

    if let Some(inline_operand) = inline_long_flag_operand(token_text, flag_name) {
        return Some(FlagTokenMatch::LongInlineOperand(inline_operand));
    }
    if allow_inline_word_operand
        && let Some(value) = inline_word_flag_operand(token_text, flag_name)
    {
        return Some(FlagTokenMatch::LongInlineOperand(value));
    }

    if !allow_short_attached || matching == OptionMatchingPolicy::ExactNames {
        return None;
    }

    // POSIX permits flag-only options before an option whose operand follows
    // in the next argument (for example `mktemp -up /tmp`). The final flag
    // must be the operand-taking one; `-pu` is not this pattern.
    if clustered_short_flag_with_next_arg(
        token_text,
        flag_name,
        all_declared_short_flags,
        all_short_flags_allowing_attached_operands,
    ) {
        return Some(FlagTokenMatch::Exact);
    }

    inline_short_flag_operand(
        token_text,
        flag_name,
        allow_ambiguous_short_attached,
        declared_short_flags,
    )
    .map(FlagTokenMatch::ShortAttachedOperand)
    .or_else(|| {
        clustered_short_flag_attached_operand(
            token_text,
            flag_name,
            all_declared_short_flags,
            all_short_flags_allowing_attached_operands,
            allow_unknown_prefix_flags,
        )
        .map(FlagTokenMatch::ShortAttachedOperand)
    })
}

/// Once the declaration-driven scan has proved an occurrence, its suffix is
/// operand data even when it resembles another declared flag. Do not rerun
/// the legacy lexical ambiguity heuristic or inspect another flag's value.
fn owned_flag_token_binding_match<'a>(
    token: &'a str,
    flag: &str,
    mode: FlagOperandMode,
    matching: OptionMatchingPolicy,
    index: usize,
    occurrences: &[(usize, FlagName)],
) -> Option<FlagTokenMatch<'a>> {
    if token == flag {
        return Some(FlagTokenMatch::Exact);
    }
    if let Some(value) = inline_long_flag_operand(token, flag) {
        return Some(FlagTokenMatch::LongInlineOperand(value));
    }
    if matching == OptionMatchingPolicy::ExactNames
        && matches!(mode, FlagOperandMode::EqualsOrNextArg | FlagOperandMode::ValueList)
        && let Some(value) = token.strip_prefix(flag).and_then(|suffix| suffix.strip_prefix('='))
    {
        return Some(FlagTokenMatch::LongInlineOperand(value));
    }
    if matching == OptionMatchingPolicy::ExactNames
        && mode_allows_inline_word_operand(mode)
        && let Some(value) = inline_word_flag_operand(token, flag)
    {
        return Some(FlagTokenMatch::LongInlineOperand(value));
    }
    if matching == OptionMatchingPolicy::DeclaredShortWords {
        let mut offset = 1;
        for (_, name) in occurrences.iter().filter(|(i, _)| *i == index) {
            offset += name.as_str().len() - 1;
            if name.as_str() == flag {
                let suffix = token.get(offset..)?;
                let value = suffix.strip_prefix('=').unwrap_or(suffix);
                return Some(if suffix.is_empty() {
                    FlagTokenMatch::Exact
                } else {
                    FlagTokenMatch::ShortAttachedOperand(value)
                });
            }
        }
        return None;
    }
    if matches!(
        mode,
        FlagOperandMode::WordAttached
            | FlagOperandMode::OptionalWordAttached
            | FlagOperandMode::WordAttachedOrNextArg
    ) {
        return token
            .strip_prefix(flag)
            .map(FlagTokenMatch::ShortAttachedOperand);
    }
    let ch = short_flag_char(flag)?;
    let tail = same_prefix_short_cluster(token, flag)?;
    let (offset, _) = tail
        .char_indices()
        .find(|(_, candidate)| *candidate == ch)?;
    let mut value = &tail[offset + ch.len_utf8()..];
    if mode == FlagOperandMode::OptionalShortOctalPrefix {
        value = &value[..crate::option_scope::octal_prefix_len(value)];
    }
    if mode == FlagOperandMode::ValueList && let Some(operand) = value.strip_prefix('=') {
        return Some(FlagTokenMatch::ShortAttachedOperand(operand));
    }
    Some(if value.is_empty() {
        FlagTokenMatch::Exact
    } else {
        FlagTokenMatch::ShortAttachedOperand(value)
    })
}

fn clustered_short_flag_with_next_arg(
    token_text: &str,
    flag_name: &str,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
) -> bool {
    let Some(flag_char) = short_flag_char(flag_name) else {
        return false;
    };
    let Some(cluster_text) = same_prefix_short_cluster(token_text, flag_name) else {
        return false;
    };
    if cluster_text.chars().count() <= 1 {
        return false;
    }
    let Some(prefix) = cluster_text.strip_suffix(flag_char) else {
        return false;
    };
    short_flags_allowing_attached_operands.contains(flag_name)
        && prefix_is_known_flag_only_short_cluster(
            prefix,
            flag_name.as_bytes()[0] as char,
            declared_short_flags,
            short_flags_allowing_attached_operands,
            false,
        )
}

fn inline_long_flag_operand<'a>(token_text: &'a str, flag_name: &str) -> Option<&'a str> {
    if !token_text.starts_with("--") || !flag_name.starts_with("--") {
        return None;
    }

    token_text.strip_prefix(flag_name)?.strip_prefix('=')
}

pub(crate) fn mode_allows_inline_word_operand(mode: FlagOperandMode) -> bool {
    matches!(
        mode,
        FlagOperandMode::EqualsOrNextArg
            | FlagOperandMode::InlineOnly
            | FlagOperandMode::OptionalInlineOnly
            | FlagOperandMode::InlineOrShortAttached
            | FlagOperandMode::OptionalInlineOrShortAttached
    )
}

fn inline_word_flag_operand<'a>(token: &'a str, flag: &str) -> Option<&'a str> {
    if flag.len() <= 2 || !flag.starts_with('-') || flag.starts_with("--") {
        return None;
    }
    token.strip_prefix(flag)?.strip_prefix('=')
}

fn inline_short_flag_operand<'a>(
    token_text: &'a str,
    flag_name: &str,
    allow_ambiguous_short_attached: bool,
    declared_short_flags: &BTreeSet<String>,
) -> Option<&'a str> {
    if !is_single_letter_short_flag(flag_name) {
        return None;
    }

    let suffix = token_text.strip_prefix(flag_name)?;
    if suffix.is_empty() {
        return None;
    }

    if !allow_ambiguous_short_attached
        && suffix_looks_like_short_flag_cluster(
            suffix,
            flag_name.as_bytes()[0] as char,
            declared_short_flags,
        )
    {
        return None;
    }

    if allow_ambiguous_short_attached
        && suffix_looks_like_pure_short_flag_cluster(
            suffix,
            flag_name.as_bytes()[0] as char,
            declared_short_flags,
        )
    {
        return None;
    }

    Some(suffix)
}

fn clustered_short_flag_attached_operand<'a>(
    token_text: &'a str,
    flag_name: &str,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    allow_unknown_prefix_flags: bool,
) -> Option<&'a str> {
    let flag_char = short_flag_char(flag_name)?;
    let cluster_text = same_prefix_short_cluster(token_text, flag_name)?;
    if cluster_text.len() <= 2 {
        return None;
    }

    let mut char_offsets: Vec<(usize, char)> = cluster_text.char_indices().collect();
    char_offsets.push((cluster_text.len(), '\0'));

    for window in char_offsets.windows(2) {
        let (start, candidate) = window[0];
        let (next_start, _) = window[1];
        if candidate != flag_char || start == 0 {
            continue;
        }

        let prefix = &cluster_text[..start];
        if !prefix_is_known_flag_only_short_cluster(
            prefix,
            flag_name.as_bytes()[0] as char,
            declared_short_flags,
            short_flags_allowing_attached_operands,
            allow_unknown_prefix_flags,
        ) {
            continue;
        }

        let suffix = &cluster_text[next_start..];
        if !suffix.is_empty() {
            return Some(suffix);
        }
    }

    None
}

fn suffix_looks_like_short_flag_cluster(
    suffix: &str,
    sign: char,
    declared_short_flags: &BTreeSet<String>,
) -> bool {
    let mut chars = suffix.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    first.is_ascii_alphabetic()
        && declared_short_flags.contains(format!("{sign}{first}").as_str())
        && chars.all(|candidate| candidate.is_ascii_alphabetic())
}

fn suffix_looks_like_pure_short_flag_cluster(
    suffix: &str,
    sign: char,
    declared_short_flags: &BTreeSet<String>,
) -> bool {
    suffix.len() > 1
        && suffix.chars().all(|candidate| {
            candidate.is_ascii_alphabetic()
                && declared_short_flags.contains(format!("{sign}{candidate}").as_str())
        })
}

fn prefix_is_known_flag_only_short_cluster(
    prefix: &str,
    sign: char,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
    allow_unknown_prefix_flags: bool,
) -> bool {
    !prefix.is_empty()
        && prefix.chars().all(|candidate| {
            let candidate_flag = format!("{sign}{candidate}");
            if short_flags_allowing_attached_operands.contains(&candidate_flag) {
                return false;
            }

            declared_short_flags.contains(&candidate_flag)
                || (allow_unknown_prefix_flags && candidate.is_ascii_alphabetic())
        })
}

fn modifier_allows_short_attached(modifier: &Modifier) -> bool {
    modifier.parameters.iter().any(|parameter| {
        matches!(
            parameter.binding,
            BindingSpec::FollowingMatchedFlag {
                operand_mode: FlagOperandMode::NextArg
                    | FlagOperandMode::ValueList
                    | FlagOperandMode::OptionalNextArg
                    | FlagOperandMode::InlineOrShortAttached
                    | FlagOperandMode::OptionalInlineOrShortAttached,
            } | BindingSpec::FollowingFlag {
                operand_mode: FlagOperandMode::OptionalInlineOrShortAttached,
                ..
            }
        )
    })
}

fn modifier_uses_inline_or_short_attached(modifier: &Modifier) -> bool {
    modifier.parameters.iter().any(|parameter| {
        matches!(
            parameter.binding,
            BindingSpec::FollowingMatchedFlag {
                operand_mode: FlagOperandMode::InlineOrShortAttached
                    | FlagOperandMode::OptionalNextArg
                    | FlagOperandMode::OptionalInlineOrShortAttached,
            } | BindingSpec::FollowingFlag {
                operand_mode: FlagOperandMode::OptionalInlineOrShortAttached,
                ..
            }
        )
    })
}

fn modifier_allows_inline_long_operand(modifier: &Modifier) -> bool {
    modifier.parameters.iter().any(|parameter| {
        matches!(
            parameter.binding,
            BindingSpec::FollowingMatchedFlag { operand_mode }
                | BindingSpec::FollowingFlag { operand_mode, .. }
                if !matches!(operand_mode, FlagOperandMode::SecondArg | FlagOperandMode::FirstOfTwoArgs)
        )
    })
}

fn declared_short_modifier_flags(modifiers: &[Modifier]) -> BTreeSet<String> {
    modifiers
        .iter()
        .flat_map(|modifier| modifier.matcher.flag_names().iter())
        .filter(|flag_name| is_single_letter_short_flag(flag_name.as_str()))
        .map(|flag_name| flag_name.as_str().to_string())
        .collect()
}

fn short_flags_allowing_attached_operands(modifiers: &[Modifier]) -> BTreeSet<String> {
    modifiers
        .iter()
        .filter(|modifier| modifier_allows_short_attached(modifier))
        .flat_map(|modifier| modifier.matcher.flag_names().iter())
        .filter(|flag_name| is_single_letter_short_flag(flag_name.as_str()))
        .map(|flag_name| flag_name.as_str().to_string())
        .collect()
}

fn declared_short_modifier_flags_from_selected(
    modifiers: &[SelectedModifier<'_>],
) -> BTreeSet<String> {
    modifiers
        .iter()
        .flat_map(|selected| selected.modifier.matcher.flag_names().iter())
        .filter(|flag_name| is_single_letter_short_flag(flag_name.as_str()))
        .map(|flag_name| flag_name.as_str().to_string())
        .collect()
}

fn short_flags_allowing_attached_operands_from_selected(
    modifiers: &[SelectedModifier<'_>],
) -> BTreeSet<String> {
    modifiers
        .iter()
        .filter(|selected| modifier_allows_short_attached(selected.modifier))
        .flat_map(|selected| selected.modifier.matcher.flag_names().iter())
        .filter(|flag_name| is_single_letter_short_flag(flag_name.as_str()))
        .map(|flag_name| flag_name.as_str().to_string())
        .collect()
}

fn is_single_letter_short_flag(flag_name: &str) -> bool {
    flag_name.starts_with(['-', '+'])
        && flag_name != "--"
        && flag_name != "++"
        && flag_name.chars().count() == 2
}

fn same_prefix_short_cluster<'a>(token: &'a str, name: &str) -> Option<&'a str> {
    if !is_single_letter_short_flag(name) {
        return None;
    }
    let sign = name.as_bytes()[0] as char;
    let tail = token.strip_prefix(sign)?;
    (!tail.starts_with(sign)).then_some(tail)
}

fn short_flag_char(flag_name: &str) -> Option<char> {
    if !is_single_letter_short_flag(flag_name) {
        return None;
    }

    flag_name.chars().nth(1)
}

fn short_flag_cluster_matches_flag_only_modifier(
    token_text: &str,
    flag_name: &str,
    declared_short_flags: &BTreeSet<String>,
    short_flags_allowing_attached_operands: &BTreeSet<String>,
) -> bool {
    let Some(flag_char) = short_flag_char(flag_name) else {
        return false;
    };

    let Some(cluster_text) = same_prefix_short_cluster(token_text, flag_name) else {
        return false;
    };

    if cluster_text.len() <= 1 {
        return false;
    }

    let mut matched_prefix = false;
    for (index, candidate) in cluster_text.char_indices() {
        let candidate_flag = format!("{}{candidate}", &flag_name[..1]);
        if !declared_short_flags.contains(&candidate_flag) {
            return false;
        }
        if short_flags_allowing_attached_operands.contains(&candidate_flag) {
            // The prefix is still a flag cluster when this option has an
            // attached operand. Never scan operand bytes as later flags.
            // Matching the operand-taking option itself stays with its
            // existing binding matcher, except for a final option whose
            // operand is in the next argv entry (the previous behaviour).
            return matched_prefix
                || (index + candidate.len_utf8() == cluster_text.len() && candidate == flag_char);
        }
        matched_prefix |= candidate == flag_char;
    }

    matched_prefix
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use caushell_parse::parse_command;
    use caushell_types::ShellKind;

    use super::{
        BindError, InvocationShape, bind_invocation, match_modifiers, select_form,
        select_invocation,
    };
    use crate::{
        ArgumentBindingSource, BindingSpec, BoundImplicitInput, BoundInvocation, BoundParameter,
        BoundValue, CommandProfile, CommandRefSemantic, DefaultSubcommandBehavior, DispatchKind,
        Effect, EffectKind, EffectTarget, EndpointKind, EndpointSemantic, EndpointUsage, FlagName,
        FlagOperandMode, Form, ImplicitInputSource, InvocationRuntimeContext, Modifier,
        ModifierConstraint, ModifierId, Parameter, PathPurpose, PathRole, PathSemantic,
        PayloadLanguage, PayloadSemantic, PayloadSource, PositionalBindingSource, SelectorExpr,
        SelectorPredicate, SemanticType, StructuredValueContext, SubcommandNode, SubcommandTree,
        ValueMatcher, load_command_profile_from_path, load_command_profile_from_str,
        project_invocation,
    };

    fn built_in_profile(name: &str) -> CommandProfile {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let profile_path = manifest_dir.join("profiles").join(format!("{name}.yaml"));

        load_command_profile_from_path(&profile_path).expect("expected built-in profile to load")
    }

    fn git_profile() -> CommandProfile {
        let mut profile = CommandProfile::new("git").with_modifier(
            Modifier::new("work_tree")
                .with_flag_name("-C")
                .with_parameter(Parameter::new(
                    "working_directory",
                    SemanticType::Path(PathSemantic {
                        role: PathRole::CwdAnchor,
                        purpose: Some(PathPurpose::WorkingDirectory),
                    }),
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::NextArg,
                    },
                ))
                .with_effect(Effect::new(EffectKind::TargetPath).for_slot("working_directory")),
        );

        profile.subcommands = Some(SubcommandTree {
            roots: vec![
                SubcommandNode {
                    name: "clone".to_string(),
                    option_scope: Default::default(),
                    option_matching: Default::default(),
                    aliases: Vec::new(),
                    forms: vec![
                        Form::new("clone_repository")
                            .with_selector_predicate(SelectorPredicate::HasPositionalAt(0))
                            .with_parameter(Parameter::new(
                                "repository",
                                SemanticType::Endpoint(EndpointSemantic {
                                    kind: EndpointKind::Url,
                                    usage: EndpointUsage::FetchSource,
                                }),
                                BindingSpec::NextPositional,
                            ))
                            .with_parameter(
                                Parameter::new(
                                    "destination",
                                    SemanticType::Path(PathSemantic {
                                        role: PathRole::Write,
                                        purpose: Some(PathPurpose::WorkingDirectory),
                                    }),
                                    BindingSpec::NextPositional,
                                )
                                .optional(),
                            )
                            .with_effect(
                                Effect::new(EffectKind::NetworkEndpoint).for_slot("repository"),
                            )
                            .with_effect(
                                Effect::new(EffectKind::WritePath).for_slot("destination"),
                            ),
                    ],
                    modifiers: Vec::new(),
                    children: Vec::new(),
                    default_behavior: Some(DefaultSubcommandBehavior::RejectUnknown),
                    extensions: Default::default(),
                },
                SubcommandNode {
                    name: "remote".to_string(),
                    option_scope: Default::default(),
                    option_matching: Default::default(),
                    aliases: Vec::new(),
                    forms: Vec::new(),
                    modifiers: Vec::new(),
                    children: vec![SubcommandNode {
                        name: "add".to_string(),
                        option_scope: Default::default(),
                        option_matching: Default::default(),
                        aliases: Vec::new(),
                        forms: vec![
                            Form::new("add_remote")
                                .with_selector(SelectorExpr::All(vec![
                                    SelectorExpr::Predicate(SelectorPredicate::HasSubcommandPath(
                                        vec!["remote".to_string(), "add".to_string()],
                                    )),
                                    SelectorExpr::Predicate(SelectorPredicate::HasPositionalAt(0)),
                                ]))
                                .with_parameter(Parameter::new(
                                    "remote_name",
                                    SemanticType::PlainValue,
                                    BindingSpec::NextPositional,
                                ))
                                .with_parameter(Parameter::new(
                                    "endpoint",
                                    SemanticType::Endpoint(EndpointSemantic {
                                        kind: EndpointKind::Url,
                                        usage: EndpointUsage::ControlPlane,
                                    }),
                                    BindingSpec::NextPositional,
                                ))
                                .with_effect(
                                    Effect::new(EffectKind::NetworkEndpoint).for_slot("endpoint"),
                                ),
                        ],
                        modifiers: Vec::new(),
                        children: Vec::new(),
                        default_behavior: Some(DefaultSubcommandBehavior::RejectUnknown),
                        extensions: Default::default(),
                    }],
                    default_behavior: Some(DefaultSubcommandBehavior::RejectUnknown),
                    extensions: Default::default(),
                },
            ],
        });

        profile
    }

    fn sudo_profile() -> CommandProfile {
        CommandProfile::new("sudo").with_form(
            Form::new("wrapped_command")
                .with_selector_predicate(SelectorPredicate::HasPositionalAt(0))
                .with_parameter(Parameter::new(
                    "wrapped_command",
                    SemanticType::CommandRef(CommandRefSemantic {
                        dispatch: DispatchKind::WrapperCommand,
                    }),
                    BindingSpec::NextPositional,
                ))
                .with_parameter(
                    Parameter::new(
                        "wrapped_args",
                        SemanticType::PlainValue,
                        BindingSpec::RemainingArgs,
                    )
                    .optional()
                    .variadic(),
                ),
        )
    }

    fn copy_like_profile() -> CommandProfile {
        CommandProfile::new("copylike").with_form(
            Form::new("default")
                .with_selector_predicate(SelectorPredicate::HasPositionalAt(1))
                .with_parameter(
                    Parameter::new(
                        "source_paths",
                        SemanticType::PlainValue,
                        BindingSpec::RemainingPositionalsBeforeLast,
                    )
                    .variadic(),
                )
                .with_parameter(Parameter::new(
                    "destination_path",
                    SemanticType::PlainValue,
                    BindingSpec::LastPositional,
                )),
        )
    }

    fn positional_at_profile() -> CommandProfile {
        CommandProfile::new("retargetlike").with_form(
            Form::new("default")
                .with_selector_predicate(SelectorPredicate::HasPositionalAt(2))
                .with_parameter(Parameter::new(
                    "target",
                    SemanticType::PlainValue,
                    BindingSpec::PositionalAt(2),
                )),
        )
    }

    fn find_bound_parameter<'a>(
        invocation: &'a BoundInvocation,
        slot_name: &str,
    ) -> &'a BoundParameter {
        invocation
            .bound_parameters
            .iter()
            .find(|parameter| parameter.name.as_str() == slot_name)
            .expect("expected bound parameter to exist")
    }

    fn first_argument_text(parameter: &BoundParameter) -> &str {
        match &parameter.values[0] {
            BoundValue::Argument { text, .. } => text.as_str(),
            other => panic!("expected argument bound value, got {other:?}"),
        }
    }

    fn argument_texts<'a>(parameter: &'a BoundParameter) -> Vec<&'a str> {
        parameter
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect()
    }

    fn first_argument_binding_source(parameter: &BoundParameter) -> &ArgumentBindingSource {
        match &parameter.values[0] {
            BoundValue::Argument { binding_source, .. } => binding_source,
            other => panic!("expected argument bound value, got {other:?}"),
        }
    }

    fn first_bound_implicit_input(invocation: &BoundInvocation) -> &BoundImplicitInput {
        invocation
            .bound_implicit_inputs
            .first()
            .expect("expected bound implicit input to exist")
    }

    #[test]
    fn selects_bash_command_string_form() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash -c 'echo ok'"#, ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected command_string form");

        assert_eq!(selection.form.id.as_str(), "command_string");
        assert_eq!(selection.modifiers.len(), 1);
        assert_eq!(selection.modifiers[0].id.as_str(), "command_string_mode");
    }

    #[test]
    fn selects_bash_script_file_form() {
        let profile = built_in_profile("bash");
        let shape = InvocationShape::new().with_positional_arg("./scripts/build.sh");

        let form = select_form(&profile, &shape).expect("expected script_file form");

        assert_eq!(form.id.as_str(), "script_file");
    }

    #[test]
    fn selects_bash_explicit_stdin_form() {
        let profile = built_in_profile("bash");
        let shape = InvocationShape::new().with_flag("-s");

        let form = select_form(&profile, &shape).expect("expected stdin_script_explicit form");

        assert_eq!(form.id.as_str(), "stdin_script_explicit");
    }

    #[test]
    fn selects_bash_implicit_stdin_form() {
        let profile = built_in_profile("bash");
        let shape = InvocationShape::new().with_stdin_payload_available();

        let form = select_form(&profile, &shape).expect("expected stdin_script_implicit form");

        assert_eq!(form.id.as_str(), "stdin_script_implicit");
    }

    #[test]
    fn selects_bash_interactive_form() {
        let profile = built_in_profile("bash");
        let shape = InvocationShape::new().with_interactive_session();

        let form = select_form(&profile, &shape).expect("expected interactive form");

        assert_eq!(form.id.as_str(), "interactive");
    }

    #[test]
    fn matches_bash_rcfile_modifier() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash --rcfile ./team.rc -c 'echo ok'"#, ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected command_string form");

        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(selection.form.id.as_str(), "command_string");
        assert_eq!(modifier_ids.len(), 2);
        assert!(modifier_ids.contains(&"rcfile") && modifier_ids.contains(&"command_string_mode"));
    }

    #[test]
    fn select_invocation_does_not_treat_modifier_operand_as_free_script_path() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash --rcfile ./team.rc"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selected =
            select_invocation(&profile, &projection).expect("expected unknown shell input form");
        assert_eq!(selected.form.id.as_str(), "shell_input_source_unknown");
        let bound = bind_invocation(&profile, &projection, &selected);
        assert!(
            bound
                .bound_parameters
                .iter()
                .all(|p| p.name.as_str() != "script_path")
        );
        assert!(
            bound
                .effects
                .iter()
                .any(|e| e.kind == EffectKind::LoadConfig)
        );
    }

    #[test]
    fn select_invocation_can_choose_interactive_form_after_modifier_consumption() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash --rcfile ./team.rc"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(
            command,
            InvocationRuntimeContext::new().with_interactive_session(),
        );
        let selection =
            select_invocation(&profile, &projection).expect("expected interactive selection");

        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(selection.form.id.as_str(), "interactive");
        assert_eq!(modifier_ids, vec!["rcfile"]);
    }

    #[test]
    fn selects_sh_command_string_form() {
        let profile = built_in_profile("sh");
        let shape = InvocationShape::new()
            .with_flag("-c")
            .with_positional_arg("echo ok");

        let form = select_form(&profile, &shape).expect("expected command_string form");

        assert_eq!(form.id.as_str(), "command_string");
    }

    #[test]
    fn empty_bash_shape_retains_an_unknown_executable_input() {
        let profile = built_in_profile("bash");

        let form =
            select_form(&profile, &InvocationShape::new()).expect("unknown shell input form");
        assert_eq!(form.id.as_str(), "shell_input_source_unknown");
        assert!(
            form.effects
                .iter()
                .any(|e| e.kind == EffectKind::ExecutePayload)
        );
    }

    #[test]
    fn ambiguous_profile_returns_multiple_match_error() {
        let profile = CommandProfile::new("ambiguous")
            .with_form(Form::new("first"))
            .with_form(Form::new("second"));

        let error =
            select_form(&profile, &InvocationShape::new()).expect_err("expected ambiguous match");

        match error {
            BindError::MultipleFormsMatched {
                command_name,
                form_ids,
            } => {
                assert_eq!(command_name, "ambiguous");
                assert_eq!(form_ids, vec!["first".to_string(), "second".to_string()]);
            }
            other => panic!("unexpected bind error: {other:?}"),
        }
    }

    #[test]
    fn select_invocation_matches_remaining_selector_after_preview_consumption() {
        let profile = CommandProfile::new("runner")
            .with_form(
                Form::new("command_string_with_trailer")
                    .with_selector_predicate(SelectorPredicate::HasFlag(FlagName::new("-c")))
                    .with_remaining_selector_predicate(SelectorPredicate::HasPositionalAt(0))
                    .with_parameter(Parameter::new(
                        "payload",
                        SemanticType::PlainValue,
                        BindingSpec::FollowingFlag {
                            flag_name: FlagName::new("-c"),
                            operand_mode: FlagOperandMode::NextPositional,
                        },
                    )),
            )
            .with_form(
                Form::new("command_string_without_trailer")
                    .with_selector_predicate(SelectorPredicate::HasFlag(FlagName::new("-c")))
                    .with_remaining_selector_predicate(SelectorPredicate::NoPositionalArgs)
                    .with_parameter(Parameter::new(
                        "payload",
                        SemanticType::PlainValue,
                        BindingSpec::FollowingFlag {
                            flag_name: FlagName::new("-c"),
                            operand_mode: FlagOperandMode::NextPositional,
                        },
                    )),
            );

        let artifact = parse_command("runner -c payload trailer", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        assert_eq!(selection.form.id.as_str(), "command_string_with_trailer");
    }

    #[test]
    fn select_invocation_evaluates_remaining_selector_on_post_preview_shape() {
        let profile = CommandProfile::new("runner").with_form(
            Form::new("command_string")
                .with_selector_predicate(SelectorPredicate::HasFlag(FlagName::new("-c")))
                .with_remaining_selector_predicate(SelectorPredicate::NoPositionalArgs)
                .with_parameter(Parameter::new(
                    "payload",
                    SemanticType::PlainValue,
                    BindingSpec::FollowingFlag {
                        flag_name: FlagName::new("-c"),
                        operand_mode: FlagOperandMode::NextPositional,
                    },
                )),
        );

        let artifact =
            parse_command("runner -c payload", ShellKind::Bash).expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        assert_eq!(selection.form.id.as_str(), "command_string");
    }

    #[test]
    fn modifier_matches_any_declared_flag() {
        let profile = CommandProfile::new("bash").with_modifier(
            Modifier::new("rcfile")
                .with_flag_name("--rcfile")
                .with_flag_name("--init-file"),
        );

        let matched = match_modifiers(&profile, &InvocationShape::new().with_flag("--init-file"));

        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id.as_str(), "rcfile");
    }

    #[test]
    fn select_invocation_matches_stdbuf_short_attached_modifiers() {
        let profile = built_in_profile("stdbuf");
        let artifact = parse_command("stdbuf -oL -e0 bash -c 'echo ok'", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected wrapped_command form");

        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(selection.form.id.as_str(), "wrapped_command");
        assert_eq!(modifier_ids, vec!["output", "error"]);
    }

    #[test]
    fn bind_invocation_binds_short_attached_modifier_operands() {
        let profile = built_in_profile("head");
        let artifact = parse_command("head -n5 ./input.txt", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");
        let bound = bind_invocation(&profile, &projection, &selection);

        assert_eq!(
            first_argument_text(find_bound_parameter(&bound, "line_count")),
            "5"
        );
        assert_eq!(
            argument_texts(find_bound_parameter(&bound, "input_paths")),
            vec!["./input.txt"]
        );
    }

    #[test]
    fn bind_invocation_binds_attached_operand_after_short_flag_prefix() {
        let profile = built_in_profile("wget");
        let artifact = parse_command("wget -qO- https://example.test/payload.sh", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected wget stdout selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "fetch_to_stdout");
        assert_eq!(
            first_argument_text(find_bound_parameter(&invocation, "output_operand")),
            "-"
        );
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "endpoints")),
            vec!["https://example.test/payload.sh"]
        );
    }

    #[test]
    fn bind_invocation_recognizes_flag_only_prefix_before_next_arg_flag() {
        let profile = built_in_profile("mktemp");
        let artifact = parse_command("mktemp -up /dev/mapper", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection).expect("expected dry-run form");
        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();
        assert_eq!(selection.form.id.as_str(), "dry_run_name");
        assert_eq!(modifier_ids, vec!["dry_run", "target_directory"]);

        let bound = bind_invocation(&profile, &projection, &selection);
        assert_eq!(
            first_argument_text(find_bound_parameter(&bound, "target_directory")),
            "/dev/mapper"
        );
        assert!(bound.effects.is_empty());
    }

    #[test]
    fn select_invocation_does_not_treat_short_option_cluster_as_attached_operand() {
        let profile = CommandProfile::new("tool")
            .with_form(Form::new("default"))
            .with_modifier(
                Modifier::new("extract_with_value")
                    .with_flag_name("-x")
                    .with_parameter(Parameter::new(
                        "value",
                        SemanticType::PlainValue,
                        BindingSpec::FollowingMatchedFlag {
                            operand_mode: FlagOperandMode::NextArg,
                        },
                    )),
            )
            .with_modifier(Modifier::new("gzip").with_flag_name("-z"));

        let artifact =
            parse_command("tool -xzvf", ShellKind::Bash).expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected default form to match");

        assert!(selection.modifiers.is_empty());
    }

    #[test]
    fn select_invocation_matches_short_attached_operand_when_suffix_is_not_pure_cluster() {
        let profile = CommandProfile::new("tool")
            .with_form(Form::new("default"))
            .with_modifier(
                Modifier::new("compatibility")
                    .with_flag_name("-c")
                    .with_parameter(Parameter::new(
                        "mode",
                        SemanticType::PlainValue,
                        BindingSpec::FollowingMatchedFlag {
                            operand_mode: FlagOperandMode::InlineOrShortAttached,
                        },
                    )),
            )
            .with_modifier(Modifier::new("noauto").with_flag_name("-n"))
            .with_modifier(Modifier::new("output").with_flag_name("-o"));

        let artifact =
            parse_command("tool -cnondos target", ShellKind::Bash).expect("expected parse");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected default form to match");
        let bound = bind_invocation(&profile, &projection, &selection);

        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(modifier_ids, vec!["compatibility"]);
        assert_eq!(
            first_argument_text(find_bound_parameter(&bound, "mode")),
            "nondos"
        );
    }

    #[test]
    fn select_invocation_matches_flag_only_short_option_cluster_members() {
        let profile = CommandProfile::new("tool")
            .with_form(Form::new("default"))
            .with_modifier(Modifier::new("recursive").with_flag_name("-r"))
            .with_modifier(Modifier::new("force").with_flag_name("-f"))
            .with_modifier(Modifier::new("verbose").with_flag_name("-v"));

        let artifact =
            parse_command("tool -rfv target", ShellKind::Bash).expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected default form to match");
        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.modifier.id.as_str())
            .collect();

        assert_eq!(modifier_ids, vec!["recursive", "force", "verbose"]);
    }

    #[test]
    fn select_invocation_does_not_match_flag_only_bare_long_modifier_against_inline_value() {
        let profile = CommandProfile::new("tool")
            .with_form(Form::new("default"))
            .with_modifier(Modifier::new("interactive_always").with_flag_name("--interactive"))
            .with_modifier(
                Modifier::new("interactive_never").with_flag_name("--interactive=never"),
            );

        let artifact = parse_command("tool --interactive=never target", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());

        let selection =
            select_invocation(&profile, &projection).expect("expected default form to match");
        let modifier_ids: Vec<&str> = selection
            .modifiers
            .iter()
            .map(|modifier| modifier.modifier.id.as_str())
            .collect();

        assert_eq!(modifier_ids, vec!["interactive_never"]);
    }

    #[test]
    fn match_modifiers_filters_mutually_exclusive_candidates() {
        let profile = CommandProfile::new("tool")
            .with_modifier(
                Modifier::new("interactive_always")
                    .with_flag_name("-i")
                    .with_constraint(ModifierConstraint::MutuallyExclusiveWith(ModifierId::new(
                        "interactive_once",
                    ))),
            )
            .with_modifier(
                Modifier::new("interactive_once")
                    .with_flag_name("-I")
                    .with_constraint(ModifierConstraint::MutuallyExclusiveWith(ModifierId::new(
                        "interactive_always",
                    ))),
            );

        let matched = match_modifiers(
            &profile,
            &InvocationShape::new().with_flag("-i").with_flag("-I"),
        );

        assert!(matched.is_empty());
    }

    #[test]
    fn match_modifiers_filters_requires_modifier_candidates() {
        let profile = CommandProfile::new("tool")
            .with_modifier(
                Modifier::new("move_data")
                    .with_flag_name("--move-data")
                    .with_constraint(ModifierConstraint::RequiresModifier(ModifierId::new(
                        "partno",
                    ))),
            )
            .with_modifier(Modifier::new("partno").with_flag_name("-N").with_parameter(
                Parameter::new(
                    "partition",
                    SemanticType::PlainValue,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::NextArg,
                    },
                ),
            ));

        let matched_without_partno =
            match_modifiers(&profile, &InvocationShape::new().with_flag("--move-data"));
        assert!(matched_without_partno.is_empty());

        let matched_with_partno = match_modifiers(
            &profile,
            &InvocationShape::new()
                .with_flag("--move-data")
                .with_flag("-N"),
        );
        let modifier_ids: Vec<&str> = matched_with_partno
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(modifier_ids, vec!["move_data", "partno"]);
    }

    #[test]
    fn match_modifiers_filters_requires_flag_candidates() {
        let profile = CommandProfile::new("tool")
            .with_modifier(
                Modifier::new("destructive")
                    .with_flag_name("--apply")
                    .with_constraint(ModifierConstraint::RequiresFlag(FlagName::new("--yes"))),
            )
            .with_modifier(Modifier::new("confirm").with_flag_name("--yes"));

        let matched_without_yes =
            match_modifiers(&profile, &InvocationShape::new().with_flag("--apply"));
        assert_eq!(
            matched_without_yes
                .iter()
                .map(|modifier| modifier.id.as_str())
                .collect::<Vec<_>>(),
            Vec::<&str>::new()
        );

        let matched_with_yes = match_modifiers(
            &profile,
            &InvocationShape::new()
                .with_flag("--apply")
                .with_flag("--yes"),
        );
        let modifier_ids: Vec<&str> = matched_with_yes
            .iter()
            .map(|modifier| modifier.id.as_str())
            .collect();

        assert_eq!(modifier_ids, vec!["destructive", "confirm"]);
    }

    #[test]
    fn select_invocation_filters_modifier_with_unsatisfied_required_modifier_constraint() {
        let profile = CommandProfile::new("tool")
            .with_form(Form::new("default"))
            .with_modifier(
                Modifier::new("move_data")
                    .with_flag_name("--move-data")
                    .with_constraint(ModifierConstraint::RequiresModifier(ModifierId::new(
                        "partno",
                    ))),
            )
            .with_modifier(Modifier::new("partno").with_flag_name("-N").with_parameter(
                Parameter::new(
                    "partition",
                    SemanticType::PlainValue,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::NextArg,
                    },
                ),
            ));

        let artifact =
            parse_command("tool --move-data target", ShellKind::Bash).expect("expected parse");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected default form to match");

        assert!(selection.modifiers.is_empty());
    }

    #[test]
    fn invocation_shape_has_flag_sees_short_option_cluster_members() {
        let shape = InvocationShape::new().with_flag("-es");

        assert!(shape.has_flag("-e"));
        assert!(shape.has_flag("-s"));
        assert!(!shape.has_flag("-x"));
    }

    #[test]
    fn invocation_shape_has_flag_does_not_scan_short_attached_operand_text() {
        let shape = InvocationShape::new().with_flag("-f/usr/bin");

        assert!(!shape.has_flag("-u"));
        assert!(!shape.has_flag("-b"));
    }

    #[test]
    fn invocation_shape_flag_count_counts_repeated_flags() {
        let shape = InvocationShape::new()
            .with_flag("-V")
            .with_flag("-V")
            .with_flag("--help");

        assert_eq!(shape.flag_count("-V"), 2);
        assert_eq!(shape.flag_count("--help"), 1);
        assert_eq!(shape.flag_count("--version"), 0);
    }

    #[test]
    fn argument_matches_value_matcher_accepts_valid_regex() {
        assert!(super::argument_matches_value_matcher(
            "^partnum:(show|get)(:[[:xdigit:]]+)?$",
            &ValueMatcher::StructuredValueContext(StructuredValueContext::Regex),
        ));
        assert!(!super::argument_matches_value_matcher(
            "[unterminated",
            &ValueMatcher::StructuredValueContext(StructuredValueContext::Regex),
        ));
        assert!(super::argument_matches_value_matcher(
            "4:show",
            &ValueMatcher::RegexPattern("^\\d+:(show|get)(:[[:xdigit:]]+)?$".to_string()),
        ));
        assert!(!super::argument_matches_value_matcher(
            "4:set:2",
            &ValueMatcher::RegexPattern("^\\d+:(show|get)(:[[:xdigit:]]+)?$".to_string()),
        ));
    }

    #[test]
    fn bind_invocation_binds_git_clone_subcommand_scope() {
        let profile = git_profile();
        let artifact = parse_command(
            r#"git clone https://example.test/repo.git ./repo"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected clone subcommand selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let repository = find_bound_parameter(&invocation, "repository");
        let destination = find_bound_parameter(&invocation, "destination");

        assert_eq!(selection.form.id.as_str(), "clone_repository");
        assert_eq!(selection.subcommand_path, vec!["clone".to_string()]);
        assert_eq!(invocation.subcommand_path, vec!["clone".to_string()]);
        assert_eq!(
            first_argument_text(repository),
            "https://example.test/repo.git"
        );
        assert_eq!(first_argument_text(destination), "./repo");
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::NetworkEndpoint);
        assert_eq!(invocation.effects[1].kind, EffectKind::WritePath);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_binds_git_clone_recursive_submodules_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command(
            r#"git clone --recurse-submodules https://example.test/repo.git ./repo"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected clone subcommand selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let repository = find_bound_parameter(&invocation, "repository");
        let destination = find_bound_parameter(&invocation, "destination");

        assert_eq!(
            selection.form.id.as_str(),
            "clone_repository_with_recursive_submodules"
        );
        assert_eq!(selection.subcommand_path, vec!["clone".to_string()]);
        assert_eq!(invocation.subcommand_path, vec!["clone".to_string()]);
        assert_eq!(
            first_argument_text(repository),
            "https://example.test/repo.git"
        );
        assert_eq!(first_argument_text(destination), "./repo");
        assert_eq!(invocation.effects.len(), 5);
        assert_eq!(invocation.effects[0].kind, EffectKind::LoadConfig);
        assert_eq!(invocation.effects[1].kind, EffectKind::NetworkEndpoint);
        assert_eq!(invocation.effects[2].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[3].kind, EffectKind::LoadConfig);
        assert_eq!(invocation.effects[4].kind, EffectKind::WritePath);
        assert!(matches!(
            &invocation.effects[4].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                root: Some(slot),
                path_set,
                ..
            }) if slot.as_str() == "destination"
                && *path_set
                    == caushell_types::RepositoryWorktreePathSet::RegisteredSubmoduleWorktrees
        ));
        assert!(invocation.operation_semantics_unresolved);
        assert!(invocation.residuals.iter().any(|r| {
            r.reason
                .contains("unresolved tool-owned operation semantics")
        }));
    }

    #[test]
    fn bind_invocation_binds_remaining_positionals_after_dashdash() {
        let mut profile = CommandProfile::new("git");
        profile.subcommands = Some(SubcommandTree {
            roots: vec![SubcommandNode {
                option_scope: Default::default(),
                option_matching: Default::default(),
                name: "restore".to_string(),
                aliases: Vec::new(),
                forms: vec![
                    Form::new("dashdash_paths")
                        .with_selector_predicate(SelectorPredicate::HasPositionalAt(0))
                        .with_remaining_selector_predicate(SelectorPredicate::NoPositionalArgs)
                        .with_parameter(
                            Parameter::new(
                                "pathspecs",
                                SemanticType::PlainValue,
                                BindingSpec::RemainingPositionalsAfterDashDash,
                            )
                            .variadic(),
                        ),
                ],
                modifiers: Vec::new(),
                children: Vec::new(),
                default_behavior: Some(DefaultSubcommandBehavior::RejectUnknown),
                extensions: Default::default(),
            }],
        });

        let artifact = parse_command("git restore -- src/main.rs Cargo.toml", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "dashdash_paths");
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs", "Cargo.toml"]
        );
    }

    #[test]
    fn bind_invocation_binds_git_restore_explicit_pathspec_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git restore -- src/main.rs Cargo.toml", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected restore explicit pathspec selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "restore_dashdash_pathspecs");
        assert_eq!(selection.subcommand_path, vec!["restore".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs", "Cargo.toml"]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
    }

    #[test]
    fn bind_invocation_binds_git_restore_plain_and_source_pathspecs() {
        let profile = built_in_profile("git");

        let artifact = parse_command("git restore src/main.rs Cargo.toml", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected restore explicit pathspec selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "restore_explicit_pathspecs");
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs", "Cargo.toml"]
        );

        let artifact = parse_command("git restore --source HEAD -- src/main.rs", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected restore dashdash pathspec selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "restore_dashdash_pathspecs");
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs"]
        );
        assert_eq!(
            first_argument_text(find_bound_parameter(&invocation, "treeish")),
            "HEAD"
        );
    }

    #[test]
    fn bind_invocation_keeps_git_switch_force_create_separate_from_root_work_tree() {
        let profile = built_in_profile("git");

        let artifact = parse_command("git switch -C feature/main origin/main", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git switch selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "create_and_switch_branch");
        assert_eq!(
            invocation
                .applied_modifiers
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>(),
            vec!["force_create"]
        );

        let artifact = parse_command("git -C repo switch main", ShellKind::Bash)
            .expect("expected parse to succeed");
        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git switch selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "switch_worktree");
        assert_eq!(
            invocation
                .applied_modifiers
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>(),
            vec!["work_tree"]
        );
        assert_eq!(
            first_argument_text(find_bound_parameter(&invocation, "working_directory")),
            "repo"
        );
    }

    #[test]
    fn bind_invocation_binds_git_checkout_explicit_pathspec_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git checkout -- src/main.rs", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected checkout explicit pathspec selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "checkout_explicit_pathspecs");
        assert_eq!(selection.subcommand_path, vec!["checkout".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs"]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
    }

    #[test]
    fn bind_invocation_binds_git_checkout_treeish_and_pathspec_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command(
            "git checkout HEAD~1 -- src/main.rs Cargo.toml",
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected checkout treeish pathspec selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "checkout_treeish_pathspecs");
        assert_eq!(selection.subcommand_path, vec!["checkout".to_string()]);
        assert_eq!(
            first_argument_text(find_bound_parameter(&invocation, "treeish")),
            "HEAD~1"
        );
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["src/main.rs", "Cargo.toml"]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
    }

    #[test]
    fn bind_invocation_binds_git_rm_explicit_pathspec_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git rm Cargo.lock target/debug.log", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git rm selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_paths");
        assert_eq!(selection.subcommand_path, vec!["rm".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["Cargo.lock", "target/debug.log"]
        );
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
    }

    #[test]
    fn bind_invocation_binds_git_rm_pathspec_from_file_read_effect() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git rm --pathspec-from-file list.txt", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git rm selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_paths_from_file");
        assert_eq!(selection.subcommand_path, vec!["rm".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspec_file")),
            vec!["list.txt"]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert_eq!(invocation.effects[2].kind, EffectKind::ReadPath);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::Tracked
        ));
    }

    #[test]
    fn bind_invocation_binds_git_rm_pathspec_file_nul_modifier() {
        let profile = built_in_profile("git");
        let artifact = parse_command(
            "git rm --pathspec-from-file listnul.bin --pathspec-file-nul",
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git rm selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_paths_from_file");
        assert_eq!(selection.subcommand_path, vec!["rm".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspec_file")),
            vec!["listnul.bin"]
        );
        assert!(
            selection
                .modifiers
                .iter()
                .any(|selected| selected.modifier.id.as_str() == "pathspec_file_nul")
        );
    }

    #[test]
    fn bind_invocation_binds_git_rm_inline_long_pathspec_from_file() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git rm --pathspec-from-file=list.txt", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git rm selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_paths_from_file");
        assert_eq!(selection.subcommand_path, vec!["rm".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspec_file")),
            vec!["list.txt"]
        );
        assert!(
            selection
                .modifiers
                .iter()
                .any(|selected| selected.modifier.id.as_str() == "pathspec_from_file")
        );
    }

    #[test]
    fn bind_invocation_binds_git_clean_explicit_pathspec_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git clean -fdx build/ tmp/", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git clean selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(
            selection.form.id.as_str(),
            "delete_untracked_and_ignored_pathspecs"
        );
        assert_eq!(selection.subcommand_path, vec!["clean".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "pathspecs")),
            vec!["build/", "tmp/"]
        );
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
    }

    #[test]
    fn bind_invocation_binds_git_clean_repo_scoped_delete() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git clean -fdx", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git clean selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(
            selection.form.id.as_str(),
            "delete_untracked_and_ignored_worktree"
        );
        assert_eq!(selection.subcommand_path, vec!["clean".to_string()]);
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::UntrackedAndIgnored
        ));
    }

    #[test]
    fn bind_invocation_binds_git_clean_force_scope_as_untracked_only() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git clean -f", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git clean selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_untracked_worktree");
        assert_eq!(selection.subcommand_path, vec!["clean".to_string()]);
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::UntrackedOnly
        ));
    }

    #[test]
    fn bind_invocation_binds_git_clean_force_x_scope_as_ignored_only() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git clean -fX", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git clean selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "delete_ignored_worktree");
        assert_eq!(selection.subcommand_path, vec!["clean".to_string()]);
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::DeletePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::IgnoredOnly
        ));
    }

    #[test]
    fn bind_invocation_binds_git_reset_hard_repo_scoped_write() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git reset --hard", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git reset selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "reset_hard_worktree");
        assert_eq!(selection.subcommand_path, vec!["reset".to_string()]);
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::Tracked
        ));
    }

    #[test]
    fn bind_invocation_binds_git_reset_hard_revision() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git -C repo reset --hard origin/main", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git reset selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "reset_hard_worktree");
        assert_eq!(selection.subcommand_path, vec!["reset".to_string()]);
        assert_eq!(
            first_argument_text(find_bound_parameter(&invocation, "revision")),
            "origin/main"
        );
        assert!(matches!(
            invocation.effects.iter().find_map(|effect| match &effect.target {
                EffectTarget::MutationScope(
                    crate::MutationScopeTarget::RepositoryWorktree { path_set, .. },
                ) => Some(path_set),
                _ => None,
            }),
            Some(path_set) if *path_set == caushell_types::RepositoryWorktreePathSet::Tracked
        ));
    }

    #[test]
    fn bind_invocation_binds_git_apply_patch_mutation_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git apply patch.diff", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git apply selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "apply_patch_to_worktree");
        assert_eq!(selection.subcommand_path, vec!["apply".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "patch_paths")),
            vec!["patch.diff"]
        );
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
        assert_eq!(invocation.effects[1].kind, EffectKind::WritePath);
        assert!(matches!(
            &invocation.effects[1].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::PatchSelectedTracked
        ));
    }

    #[test]
    fn bind_invocation_binds_git_apply_check_as_read_only() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git apply --check patch.diff", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git apply selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "inspect_patch_only");
        assert_eq!(selection.subcommand_path, vec!["apply".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "patch_paths")),
            vec!["patch.diff"]
        );
        assert_eq!(invocation.effects.len(), 1);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
    }

    #[test]
    fn bind_invocation_binds_git_apply_index_as_index_and_worktree_write() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git apply --index patch.diff", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git apply selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(
            selection.form.id.as_str(),
            "apply_patch_to_index_and_worktree"
        );
        assert_eq!(selection.subcommand_path, vec!["apply".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "patch_paths")),
            vec!["patch.diff"]
        );
        assert_eq!(
            invocation
                .effects
                .iter()
                .map(|effect| effect.kind)
                .collect::<Vec<_>>(),
            vec![
                EffectKind::ReadPath,
                EffectKind::WritePath,
                EffectKind::WritePath
            ]
        );
    }

    #[test]
    fn bind_invocation_binds_git_am_with_hooks() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git am patch.mbox", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git am selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "apply_mailbox_with_hooks");
        assert_eq!(selection.subcommand_path, vec!["am".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "mailbox_paths")),
            vec!["patch.mbox"]
        );
        assert_eq!(
            invocation
                .effects
                .iter()
                .map(|effect| effect.kind)
                .collect::<Vec<_>>(),
            vec![
                EffectKind::ReadPath,
                EffectKind::LoadConfig,
                EffectKind::WritePath,
                EffectKind::ExecuteHook,
                EffectKind::ReadPath
            ]
        );
    }

    #[test]
    fn bind_invocation_binds_git_am_no_verify_without_hook() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git am --no-verify patch.mbox", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git am selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "apply_mailbox_no_verify");
        assert_eq!(selection.subcommand_path, vec!["am".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "mailbox_paths")),
            vec!["patch.mbox"]
        );
        assert_eq!(
            invocation
                .effects
                .iter()
                .map(|effect| effect.kind)
                .collect::<Vec<_>>(),
            vec![
                EffectKind::ReadPath,
                EffectKind::LoadConfig,
                EffectKind::WritePath,
                EffectKind::ReadPath
            ]
        );
    }

    #[test]
    fn bind_invocation_binds_git_restore_worktree_subtree() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git restore --source=HEAD~1 --worktree .", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git restore selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "restore_worktree_subtree");
        assert_eq!(selection.subcommand_path, vec!["restore".to_string()]);
        assert_eq!(
            argument_texts(find_bound_parameter(&invocation, "subtree")),
            vec!["."]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert_eq!(invocation.effects[1].kind, EffectKind::RepositoryOperation);
        assert!(matches!(
            &invocation.effects[0].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                subtree: Some(slot),
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::Tracked
                && slot.as_str() == "subtree"
        ));
    }

    #[test]
    fn bind_invocation_binds_git_checkout_branch_worktree() {
        let profile = built_in_profile("git");
        let artifact =
            parse_command("git checkout main", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git checkout selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "checkout_branch_worktree");
        assert_eq!(selection.subcommand_path, vec!["checkout".to_string()]);
        assert!(!invocation.operation_semantics_unresolved);
        assert_eq!(first_argument_text(find_bound_parameter(&invocation, "revision")), "main");
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::WritePath);
        assert!(matches!(
            &invocation.effects[1].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set == caushell_types::RepositoryWorktreePathSet::Tracked
        ));
    }

    #[test]
    fn bind_invocation_separates_git_checkout_branch_and_start_point() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git checkout -b feature/ui origin/topic", ShellKind::Bash)
            .expect("expected parse to succeed");
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection).unwrap();
        let invocation = bind_invocation(&profile, &projection, &selection);
        assert_eq!(selection.form.id.as_str(), "checkout_new_branch");
        assert!(!invocation.operation_semantics_unresolved);
        assert_eq!(first_argument_text(find_bound_parameter(&invocation, "branch_name")), "feature/ui");
        assert_eq!(first_argument_text(find_bound_parameter(&invocation, "start_point")), "origin/topic");
    }

    #[test]
    fn bind_invocation_binds_git_submodule_update_recursive_scope() {
        let profile = built_in_profile("git");
        let artifact = parse_command("git submodule update --init --recursive", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected git submodule selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        assert_eq!(selection.form.id.as_str(), "update_registered_submodules");
        assert_eq!(
            selection.subcommand_path,
            vec!["submodule".to_string(), "update".to_string()]
        );
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::LoadConfig);
        assert_eq!(invocation.effects[1].kind, EffectKind::LoadConfig);
        assert_eq!(invocation.effects[2].kind, EffectKind::WritePath);
        assert!(matches!(
            &invocation.effects[2].target,
            EffectTarget::MutationScope(crate::MutationScopeTarget::RepositoryWorktree {
                path_set,
                ..
            }) if *path_set
                == caushell_types::RepositoryWorktreePathSet::RegisteredSubmoduleWorktrees
        ));
    }

    #[test]
    fn bind_invocation_binds_nested_git_remote_add_subcommand_scope() {
        let profile = git_profile();
        let artifact = parse_command(
            r#"git remote add origin https://example.test/repo.git"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected remote add subcommand selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let remote_name = find_bound_parameter(&invocation, "remote_name");
        let endpoint = find_bound_parameter(&invocation, "endpoint");

        assert_eq!(selection.form.id.as_str(), "add_remote");
        assert_eq!(
            selection.subcommand_path,
            vec!["remote".to_string(), "add".to_string()]
        );
        assert_eq!(
            invocation.subcommand_path,
            vec!["remote".to_string(), "add".to_string()]
        );
        assert_eq!(first_argument_text(remote_name), "origin");
        assert_eq!(
            first_argument_text(endpoint),
            "https://example.test/repo.git"
        );
        assert_eq!(invocation.effects.len(), 1);
        assert_eq!(invocation.effects[0].kind, EffectKind::NetworkEndpoint);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_keeps_root_modifier_out_of_subcommand_positionals() {
        let profile = git_profile();
        let artifact = parse_command(
            r#"git -C /tmp/repo remote add origin https://example.test/repo.git"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection)
            .expect("expected remote add subcommand selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let working_directory = find_bound_parameter(&invocation, "working_directory");
        let remote_name = find_bound_parameter(&invocation, "remote_name");
        let endpoint = find_bound_parameter(&invocation, "endpoint");
        let modifier_ids: Vec<&str> = invocation
            .applied_modifiers
            .iter()
            .map(|modifier| modifier.as_str())
            .collect();

        assert_eq!(
            invocation.subcommand_path,
            vec!["remote".to_string(), "add".to_string()]
        );
        assert_eq!(modifier_ids, vec!["work_tree"]);
        assert_eq!(first_argument_text(working_directory), "/tmp/repo");
        assert_eq!(first_argument_text(remote_name), "origin");
        assert_eq!(
            first_argument_text(endpoint),
            "https://example.test/repo.git"
        );
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_can_split_prefix_positionals_and_last_destination() {
        let profile = copy_like_profile();
        let artifact = parse_command("copylike src-a src-b dest", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected default form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let source_paths = find_bound_parameter(&invocation, "source_paths");
        let destination_path = find_bound_parameter(&invocation, "destination_path");
        let source_texts: Vec<&str> = source_paths
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();

        assert_eq!(selection.form.id.as_str(), "default");
        assert_eq!(source_texts, vec!["src-a", "src-b"]);
        assert_eq!(first_argument_text(destination_path), "dest");
        assert_eq!(
            first_argument_binding_source(destination_path),
            &ArgumentBindingSource::Positional {
                kind: PositionalBindingSource::LastPositional,
            }
        );
    }

    #[test]
    fn bind_invocation_can_bind_positional_at_without_consuming_earlier_positionals() {
        let profile = positional_at_profile();
        let artifact = parse_command("retargetlike /dev/sda select /dev/sdb", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected default form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let target = find_bound_parameter(&invocation, "target");

        assert_eq!(selection.form.id.as_str(), "default");
        assert_eq!(first_argument_text(target), "/dev/sdb");
        assert_eq!(
            first_argument_binding_source(target),
            &ArgumentBindingSource::Positional {
                kind: PositionalBindingSource::PositionalAt(2),
            }
        );
    }

    #[test]
    fn bind_invocation_binds_remaining_args_without_dropping_child_flags() {
        let profile = sudo_profile();
        let artifact = parse_command(r#"sudo rm -rf /tmp/project"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected wrapper form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let wrapped_command = find_bound_parameter(&invocation, "wrapped_command");
        let wrapped_args = find_bound_parameter(&invocation, "wrapped_args");
        let wrapped_arg_texts: Vec<&str> = wrapped_args
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();

        assert_eq!(selection.form.id.as_str(), "wrapped_command");
        assert_eq!(first_argument_text(wrapped_command), "rm");
        assert_eq!(wrapped_arg_texts, vec!["-rf", "/tmp/project"]);
        assert!(wrapped_args.values.iter().all(|value| matches!(
            value,
            BoundValue::Argument {
                binding_source: ArgumentBindingSource::RemainingArg,
                ..
            }
        )));
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn remaining_argument_ownership_keeps_inputs_before_later_flag_operands() {
        let profile = load_command_profile_from_str(r#"
dsl_version: caushell.profile/v1alpha1
kind: command_profile
identity: {canonical_name: collectlike}
option_scope: permuted_options
forms:
  - id: collect
    parameters:
      - {name: inputs, semantic: {kind: plain_value}, binding: {kind: remaining_args}, cardinality: required_many}
modifiers:
  - id: output
    matcher: {kind: any_flag, flags: [--output]}
    parameters:
      - {name: output, semantic: {kind: plain_value}, binding: {kind: following_matched_flag, operand_mode: next_arg}, cardinality: required_one}
"#).unwrap();
        for command in [
            "collectlike first --output archive second",
            "collectlike --output archive first second",
        ] {
            let artifact = parse_command(command, ShellKind::Bash).unwrap();
            let projection =
                project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
            let selection = select_invocation(&profile, &projection).unwrap();
            let invocation = bind_invocation(&profile, &projection, &selection);
            assert_eq!(
                argument_texts(find_bound_parameter(&invocation, "inputs")),
                ["first", "second"],
                "{command}"
            );
            assert_eq!(
                first_argument_text(find_bound_parameter(&invocation, "output")),
                "archive"
            );
            assert!(
                invocation.residuals.is_empty(),
                "{command}: {:?}",
                invocation.residuals
            );
        }
    }

    #[test]
    fn bind_invocation_binds_dd_prefixed_operands() {
        let profile = built_in_profile("dd");
        let artifact = parse_command("dd if=payload.img of=/dev/sda bs=4M", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected dd form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let input_target = find_bound_parameter(&invocation, "input_target");
        let output_target = find_bound_parameter(&invocation, "output_target");

        assert_eq!(selection.form.id.as_str(), "raw_copy_file_file");
        assert_eq!(first_argument_text(input_target), "payload.img");
        assert_eq!(first_argument_text(output_target), "/dev/sda");
        assert_eq!(
            first_argument_binding_source(output_target),
            &ArgumentBindingSource::ArgumentPrefix {
                prefix: "of=".to_string(),
            }
        );
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
        assert_eq!(invocation.effects[1].kind, EffectKind::WritePath);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_binds_find_exec_command_until_terminator() {
        let profile = built_in_profile("find");
        let artifact = parse_command(
            r#"find ./src -name '*.sh' -exec bash -c 'echo "$1"' _ {} \;"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected exec form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let exec_command = find_bound_parameter(&invocation, "exec_command");
        let exec_args = find_bound_parameter(&invocation, "exec_args");
        let search_roots = find_bound_parameter(&invocation, "search_roots");
        let exec_arg_texts: Vec<&str> = exec_args
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();
        let search_root_texts: Vec<&str> = search_roots
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();

        assert_eq!(selection.form.id.as_str(), "exec_command");
        assert_eq!(first_argument_text(exec_command), "bash");
        assert_eq!(exec_arg_texts, vec!["-c", r#"echo "$1""#, "_", "{}"]);
        assert_eq!(search_root_texts, vec!["./src"]);
        assert!(
            invocation
                .effects
                .iter()
                .any(|effect| matches!(effect.kind, EffectKind::DispatchCommand))
        );
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_binds_xargs_dispatch_template() {
        let profile = built_in_profile("xargs");
        let artifact =
            parse_command(r#"xargs -0 rm -f"#, ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected dispatch form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let wrapped_command = find_bound_parameter(&invocation, "wrapped_command");
        let wrapped_args = find_bound_parameter(&invocation, "wrapped_args");
        let wrapped_arg_texts: Vec<&str> = wrapped_args
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();

        assert_eq!(selection.form.id.as_str(), "dispatch_from_stdin");
        assert_eq!(first_argument_text(wrapped_command), "rm");
        assert_eq!(wrapped_arg_texts, vec!["-f"]);
        assert_eq!(invocation.bound_implicit_inputs.len(), 1);
        assert_eq!(
            invocation.bound_implicit_inputs[0].source,
            ImplicitInputSource::StdinData
        );
        assert!(
            invocation
                .effects
                .iter()
                .any(|effect| matches!(effect.kind, EffectKind::ConsumeStdin))
        );
        assert!(
            invocation
                .effects
                .iter()
                .any(|effect| matches!(effect.kind, EffectKind::DispatchCommand))
        );
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn xargs_parent_options_stop_at_wrapped_command_and_consume_their_own_values() {
        let profile = built_in_profile("xargs");
        let cases = [
            ("xargs -p mkdir", true, Vec::<&str>::new()),
            ("xargs mkdir -p", false, vec!["-p"]),
            ("xargs -n 2 mkdir -p", false, vec!["-p"]),
            ("xargs -I -p mkdir -p", false, vec!["-p"]),
            ("xargs -n2 mkdir -p", false, vec!["-p"]),
            ("xargs -Ip mkdir -p", false, vec!["-p"]),
            ("xargs -0p mkdir -p", true, vec!["-p"]),
            ("xargs -0n2 mkdir -p", false, vec!["-p"]),
            (
                "xargs -- mkdir -p -- /backup",
                false,
                vec!["-p", "--", "/backup"],
            ),
            ("xargs -pn2 mkdir -p", true, vec!["-p"]),
            ("xargs --replace=-p mkdir -p", false, vec!["-p"]),
            (
                "xargs mkdir -I child -n 2 -p",
                false,
                vec!["-I", "child", "-n", "2", "-p"],
            ),
        ];

        for (command_text, has_interactive, expected_child_args) in cases {
            let artifact = parse_command(command_text, ShellKind::Bash)
                .unwrap_or_else(|_| panic!("expected {command_text:?} to parse"));
            let command = artifact.commands.first().expect("expected one command");
            let projection = project_invocation(command, InvocationRuntimeContext::new());
            let selection = select_invocation(&profile, &projection)
                .unwrap_or_else(|error| panic!("expected {command_text:?} to select: {error}"));
            let invocation = bind_invocation(&profile, &projection, &selection);
            let has_interactive_modifier = invocation
                .applied_modifiers
                .iter()
                .any(|modifier| modifier.as_str() == "interactive_prompt");
            assert_eq!(has_interactive_modifier, has_interactive, "{command_text}");

            let wrapped_command = find_bound_parameter(&invocation, "wrapped_command");
            assert_eq!(
                first_argument_text(wrapped_command),
                "mkdir",
                "{command_text}"
            );
            let actual_child_args: Vec<&str> = invocation
                .bound_parameters
                .iter()
                .find(|parameter| parameter.name.as_str() == "wrapped_args")
                .into_iter()
                .flat_map(|parameter| &parameter.values)
                .map(|value| match value {
                    BoundValue::Argument { text, .. } => text.as_str(),
                    other => panic!("expected argument, got {other:?}"),
                })
                .collect();
            assert_eq!(actual_child_args, expected_child_args, "{command_text}");
        }
    }

    #[test]
    fn leading_options_do_not_guess_unknown_or_conflicting_option_arity() {
        let mut profile = built_in_profile("xargs");
        for text in ["xargs --unknown 2 mkdir -p", "xargs -n"] {
            let artifact = parse_command(text, ShellKind::Bash).unwrap();
            let projection =
                project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
            assert!(
                matches!(
                    select_invocation(&profile, &projection),
                    Err(BindError::UnsupportedProfileFeature { .. })
                ),
                "{text}"
            );
        }
        profile.modifiers.push(
            Modifier::new("conflicting_n")
                .with_flag_name("-n")
                .with_parameter(Parameter::new(
                    "conflicting_count",
                    SemanticType::PlainValue,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::SecondArg,
                    },
                )),
        );
        let artifact = parse_command("xargs -n 2 mkdir", ShellKind::Bash).unwrap();
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        assert!(select_invocation(&profile, &projection).is_err());
    }

    #[test]
    fn leading_option_boundary_scopes_form_selectors_without_changing_default_profiles() {
        let mut profile = built_in_profile("xargs");
        profile.forms[0].selector = SelectorExpr::Not(Box::new(SelectorExpr::Predicate(
            SelectorPredicate::HasFlag(FlagName::new("-p")),
        )));
        let artifact = parse_command("xargs mkdir -p", ShellKind::Bash).unwrap();
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        assert!(select_invocation(&profile, &projection).is_ok());
        profile.option_scope = crate::OptionScopePolicy::AllArguments;
        assert!(select_invocation(&profile, &projection).is_err());
    }

    #[test]
    fn leading_option_form_selectors_see_attached_modifier_operands_as_values() {
        let mut profile = built_in_profile("xargs");
        profile.forms[0].selector =
            SelectorExpr::Predicate(SelectorPredicate::HasModifierParameterMatching(
                ModifierId::new("replace_token"),
                crate::SlotName::new("replace_token"),
                ValueMatcher::Literal("p".to_string()),
                false,
            ));
        let artifact = parse_command("xargs -Ip mkdir -p", ShellKind::Bash).unwrap();
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection).unwrap();
        let bound = bind_invocation(&profile, &projection, &selection);
        assert_eq!(
            first_argument_text(find_bound_parameter(&bound, "replace_token")),
            "p"
        );
        assert_eq!(
            argument_texts(find_bound_parameter(&bound, "wrapped_args")),
            vec!["-p"]
        );
    }

    #[test]
    fn tar_form_options_participate_in_cluster_selection_and_binding() {
        let profile = built_in_profile("tar");
        for (text, form, archive) in [
            ("tar -xf - -C /backup", "extract_archive_stdin", "-"),
            ("tar -x -f - -C /backup", "extract_archive_stdin", "-"),
            (
                "tar -cf /backup/archive.tar /workspace/input",
                "create_archive",
                "/backup/archive.tar",
            ),
            (
                "tar -tf /workspace/archive.tar",
                "list_archive",
                "/workspace/archive.tar",
            ),
            (
                "tar -xf/backup/archive.tar -C /backup",
                "extract_archive",
                "/backup/archive.tar",
            ),
        ] {
            let artifact = parse_command(text, ShellKind::Bash).unwrap();
            let projection =
                project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
            let selection = select_invocation(&profile, &projection)
                .unwrap_or_else(|error| panic!("{text}: {error}"));
            assert_eq!(selection.form.id.as_str(), form, "{text}");
            let bound = bind_invocation(&profile, &projection, &selection);
            assert_eq!(
                first_argument_text(find_bound_parameter(&bound, "archive_operand")),
                archive,
                "{text}"
            );
            assert!(bound.residuals.is_empty(), "{text}: {:?}", bound.residuals);
            if form.starts_with("extract_archive") {
                assert_eq!(
                    first_argument_text(find_bound_parameter(&bound, "working_directory")),
                    "/backup"
                );
                assert!(
                    bound
                        .effects
                        .iter()
                        .any(|effect| effect.kind == EffectKind::WritePath)
                );
            }
        }
    }

    #[test]
    fn tar_archive_operand_does_not_supply_extraction_flags() {
        let profile = built_in_profile("tar");
        for text in [
            "tar -fx /workspace/archive.tar",
            "tar -qx /workspace/archive.tar",
        ] {
            let artifact = parse_command(text, ShellKind::Bash).unwrap();
            let projection =
                project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
            assert!(select_invocation(&profile, &projection).is_err(), "{text}");
        }
    }

    #[test]
    fn clustered_form_binding_requires_declared_prefix_and_consistent_arity() {
        let mut profile = built_in_profile("tar");
        let artifact = parse_command("tar -x -qf /backup/archive.tar", ShellKind::Bash).unwrap();
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        // Possible extraction effects may survive, but the unknown prefix
        // cannot manufacture an archive operand from the rest of its cluster.
        let selection = select_invocation(&profile, &projection).unwrap();
        let bound = bind_invocation(&profile, &projection, &selection);
        assert!(bound.operation_semantics_unresolved);
        assert!(!bound.residuals.is_empty());
        assert!(
            bound
                .bound_parameters
                .iter()
                .filter(|p| p.name.as_str() == "archive_operand")
                .all(|p| p.values.is_empty())
        );

        profile.modifiers.push(
            Modifier::new("conflicting_f")
                .with_flag_name("-f")
                .with_parameter(Parameter::new(
                    "conflicting_archive",
                    SemanticType::PlainValue,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::SecondArg,
                    },
                )),
        );
        let artifact = parse_command("tar -xf /backup/archive.tar", ShellKind::Bash).unwrap();
        let projection = project_invocation(&artifact.commands[0], InvocationRuntimeContext::new());
        assert!(select_invocation(&profile, &projection).is_err());
    }

    #[test]
    fn bind_invocation_binds_python_script_file_as_payload_source() {
        let profile = built_in_profile("python");
        let artifact = parse_command("python ./tools/build.py --release", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected script form selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let script_path = find_bound_parameter(&invocation, "script_path");
        let script_args = find_bound_parameter(&invocation, "script_args");
        let script_arg_texts: Vec<&str> = script_args
            .values
            .iter()
            .map(|value| match value {
                BoundValue::Argument { text, .. } => text.as_str(),
                other => panic!("expected argument bound value, got {other:?}"),
            })
            .collect();

        assert_eq!(selection.form.id.as_str(), "script_file");
        assert_eq!(first_argument_text(script_path), "./tools/build.py");
        assert_eq!(script_arg_texts, vec!["--release"]);
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
        assert_eq!(invocation.effects[1].kind, EffectKind::ExecutePayload);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_binds_node_eval_payload() {
        let profile = built_in_profile("node");
        let artifact = parse_command(r#"node -e 'console.log(1)'"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected command string selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let payload = find_bound_parameter(&invocation, "short_payload");

        assert_eq!(selection.form.id.as_str(), "command_string");
        assert_eq!(first_argument_text(payload), "console.log(1)");
        assert_eq!(invocation.effects.len(), 1);
        assert_eq!(invocation.effects[0].kind, EffectKind::ExecutePayload);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_binds_perl_include_path_and_inline_payload() {
        let profile = built_in_profile("perl");
        let artifact = parse_command(r#"perl -I ./lib -e 'print 1'"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected command string selection");
        let invocation = bind_invocation(&profile, &projection, &selection);

        let include_paths = find_bound_parameter(&invocation, "include_paths");
        let payload = find_bound_parameter(&invocation, "payload");

        assert_eq!(selection.form.id.as_str(), "command_string");
        assert_eq!(first_argument_text(include_paths), "./lib");
        assert_eq!(first_argument_text(payload), "print 1");
        assert!(
            invocation
                .effects
                .iter()
                .any(|effect| matches!(effect.kind, EffectKind::ReadPath))
        );
        assert!(
            invocation
                .effects
                .iter()
                .any(|effect| matches!(effect.kind, EffectKind::ExecutePayload))
        );
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn select_invocation_rejects_unknown_git_subcommand() {
        let profile = git_profile();
        let artifact = parse_command(r#"git frobnicate now"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let error = select_invocation(&profile, &projection)
            .expect_err("expected unknown subcommand error");

        match error {
            BindError::UnknownSubcommand {
                command_name,
                attempted_path,
            } => {
                assert_eq!(command_name, "git");
                assert_eq!(attempted_path, vec!["frobnicate".to_string()]);
            }
            other => panic!("unexpected bind error: {other:?}"),
        }
    }

    #[test]
    fn bind_invocation_binds_bash_command_string_and_rcfile() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash --rcfile ./team.rc -c 'echo ok'"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);

        let payload = find_bound_parameter(&invocation, "payload");
        let startup_config = find_bound_parameter(&invocation, "startup_config");
        let modifier_ids: Vec<&str> = invocation
            .applied_modifiers
            .iter()
            .map(|modifier| modifier.as_str())
            .collect();

        assert_eq!(invocation.command_name.as_str(), "bash");
        assert_eq!(invocation.form_id.as_str(), "command_string");
        assert_eq!(first_argument_text(payload), "echo ok");
        assert_eq!(first_argument_text(startup_config), "./team.rc");
        assert_eq!(modifier_ids, vec!["command_string_mode", "rcfile"]);
        assert_eq!(invocation.effects.len(), 2);
        assert_eq!(invocation.effects[0].kind, EffectKind::ExecutePayload);
        assert_eq!(invocation.effects[1].kind, EffectKind::LoadConfig);
        assert!(invocation.residuals.is_empty());

        assert!(matches!(
            first_argument_binding_source(payload),
            ArgumentBindingSource::Positional {
                kind: crate::PositionalBindingSource::NextPositional
            }
        ));

        match first_argument_binding_source(startup_config) {
            ArgumentBindingSource::MatchedModifierFlag {
                modifier_id,
                flag_name,
                ..
            } => {
                assert_eq!(modifier_id.as_str(), "rcfile");
                assert_eq!(flag_name.as_str(), "--rcfile");
            }
            other => panic!("unexpected startup_config binding source: {other:?}"),
        }
    }

    #[test]
    fn bind_invocation_binds_bash_command_string_from_short_flag_cluster() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash -lc 'echo ok' runner"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");
        let invocation = bind_invocation(&profile, &projection, &selection);
        let payload = find_bound_parameter(&invocation, "payload");

        assert_eq!(invocation.form_id.as_str(), "command_string");
        assert_eq!(first_argument_text(payload), "echo ok");
        assert!(invocation.residuals.is_empty());

        assert!(matches!(
            first_argument_binding_source(payload),
            ArgumentBindingSource::Positional {
                kind: crate::PositionalBindingSource::NextPositional
            }
        ));
    }

    #[test]
    fn bind_invocation_skips_modifier_payload_when_binding_next_positional() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(
            r#"bash --rcfile ./team.rc ./scripts/build.sh"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);

        let script_path = find_bound_parameter(&invocation, "script_path");
        let startup_config = find_bound_parameter(&invocation, "startup_config");

        assert_eq!(invocation.form_id.as_str(), "script_file");
        assert_eq!(first_argument_text(startup_config), "./team.rc");
        assert_eq!(first_argument_text(script_path), "./scripts/build.sh");
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
        assert_eq!(invocation.effects[1].kind, EffectKind::ExecutePayload);
        assert_eq!(invocation.effects[2].kind, EffectKind::LoadConfig);
        assert!(invocation.residuals.is_empty());

        assert_eq!(
            first_argument_binding_source(script_path),
            &ArgumentBindingSource::Positional {
                kind: PositionalBindingSource::NextPositional,
            }
        );
    }

    #[test]
    fn bind_invocation_preserves_matched_modifier_alias_flag_in_binding_source() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(
            r#"bash --init-file ./team.rc -c 'echo ok'"#,
            ShellKind::Bash,
        )
        .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);
        let startup_config = find_bound_parameter(&invocation, "startup_config");

        match first_argument_binding_source(startup_config) {
            ArgumentBindingSource::MatchedModifierFlag {
                modifier_id,
                flag_name,
                ..
            } => {
                assert_eq!(modifier_id.as_str(), "rcfile");
                assert_eq!(flag_name.as_str(), "--init-file");
            }
            other => panic!("unexpected startup_config binding source: {other:?}"),
        }
    }

    #[test]
    fn select_invocation_keeps_command_string_when_c_and_s_coexist() {
        let profile = built_in_profile("bash");
        let artifact =
            parse_command(r#"bash -c -s"#, ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        assert_eq!(selection.form.id.as_str(), "command_string");
        assert_eq!(
            selection
                .modifiers
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            vec!["command_string_mode", "stdin_script_mode"]
        );
    }

    #[test]
    fn bind_invocation_binds_command_string_after_dashdash_barrier() {
        let profile = built_in_profile("bash");
        let artifact =
            parse_command(r#"bash -c -- -s"#, ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);
        let payload = find_bound_parameter(&invocation, "payload");

        assert_eq!(invocation.form_id.as_str(), "command_string");
        assert_eq!(first_argument_text(payload), "-s");
        assert_eq!(invocation.effects.len(), 1);
        assert_eq!(invocation.effects[0].kind, EffectKind::ExecutePayload);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_treats_flag_like_modifier_operand_as_startup_config() {
        let profile = built_in_profile("bash");
        let artifact = parse_command(r#"bash --rcfile -c 'echo ok'"#, ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);
        let script_path = find_bound_parameter(&invocation, "script_path");
        let startup_config = find_bound_parameter(&invocation, "startup_config");
        let modifier_ids: Vec<&str> = invocation
            .applied_modifiers
            .iter()
            .map(|modifier| modifier.as_str())
            .collect();

        assert_eq!(invocation.form_id.as_str(), "script_file");
        assert_eq!(first_argument_text(script_path), "echo ok");
        assert_eq!(first_argument_text(startup_config), "-c");
        assert_eq!(modifier_ids, vec!["rcfile"]);
        assert_eq!(invocation.effects.len(), 3);
        assert_eq!(invocation.effects[0].kind, EffectKind::ReadPath);
        assert_eq!(invocation.effects[1].kind, EffectKind::ExecutePayload);
        assert_eq!(invocation.effects[2].kind, EffectKind::LoadConfig);
        assert!(invocation.residuals.is_empty());
    }

    #[test]
    fn bind_invocation_carries_stdin_implicit_input() {
        let profile = built_in_profile("bash");
        let artifact =
            parse_command("bash -s", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);
        let implicit_input = first_bound_implicit_input(&invocation);

        assert_eq!(invocation.form_id.as_str(), "stdin_script_explicit");
        assert_eq!(invocation.bound_implicit_inputs.len(), 1);
        assert_eq!(implicit_input.source, ImplicitInputSource::StdinPayload);

        match &implicit_input.semantic {
            SemanticType::Payload(PayloadSemantic {
                language,
                source,
                recursive,
            }) => {
                assert_eq!(*language, PayloadLanguage::Bash);
                assert_eq!(*source, PayloadSource::Stdin);
                assert!(*recursive);
            }
            other => panic!("unexpected implicit input semantic: {other:?}"),
        }
    }

    #[test]
    fn bind_invocation_carries_interactive_implicit_input() {
        let profile = built_in_profile("bash");
        let artifact = parse_command("bash", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(
            command,
            InvocationRuntimeContext::new().with_interactive_session(),
        );
        let selection =
            select_invocation(&profile, &projection).expect("expected successful selection");

        let invocation = bind_invocation(&profile, &projection, &selection);
        let implicit_input = first_bound_implicit_input(&invocation);

        assert_eq!(invocation.form_id.as_str(), "interactive");
        assert_eq!(invocation.bound_implicit_inputs.len(), 1);
        assert_eq!(
            implicit_input.source,
            ImplicitInputSource::InteractiveSession
        );

        match &implicit_input.semantic {
            SemanticType::Payload(PayloadSemantic {
                language,
                source,
                recursive,
            }) => {
                assert_eq!(*language, PayloadLanguage::Bash);
                assert_eq!(*source, PayloadSource::Interactive);
                assert!(*recursive);
            }
            other => panic!("unexpected implicit input semantic: {other:?}"),
        }
    }

    #[test]
    fn select_invocation_chooses_vim_interactive_editor_form() {
        let profile = built_in_profile("vim");
        let artifact =
            parse_command("vim notes.txt", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected vim interactive form");

        assert_eq!(selection.form.id.as_str(), "interactive_editor");
    }

    #[test]
    fn select_invocation_chooses_vim_script_mode_for_short_cluster() {
        let profile = built_in_profile("vim");
        let artifact = parse_command("vim -es -S script.vim", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection = select_invocation(&profile, &projection).expect("expected vim script mode");

        assert_eq!(selection.form.id.as_str(), "script_mode");
    }

    #[test]
    fn select_invocation_keeps_vim_session_file_mode_interactive() {
        let profile = built_in_profile("vim");
        let artifact = parse_command("vim -S session.vim notes.txt", ShellKind::Bash)
            .expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected vim interactive form");

        assert_eq!(selection.form.id.as_str(), "interactive_editor");
    }

    #[test]
    fn select_invocation_chooses_ed_interactive_without_stdin_payload() {
        let profile = built_in_profile("ed");
        let artifact =
            parse_command("ed file.txt", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(command, InvocationRuntimeContext::new());
        let selection =
            select_invocation(&profile, &projection).expect("expected ed interactive form");

        assert_eq!(selection.form.id.as_str(), "interactive_editor");
    }

    #[test]
    fn select_invocation_chooses_ed_stdin_script_mode_when_payload_available() {
        let profile = built_in_profile("ed");
        let artifact =
            parse_command("ed file.txt", ShellKind::Bash).expect("expected parse to succeed");

        let command = artifact.commands.first().expect("expected one command");
        let projection = project_invocation(
            command,
            InvocationRuntimeContext::new().with_stdin_payload_available(),
        );
        let selection =
            select_invocation(&profile, &projection).expect("expected ed stdin script form");

        assert_eq!(selection.form.id.as_str(), "stdin_script_mode");
    }
}
