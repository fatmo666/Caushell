//! Declarative option ownership, independent of any particular command.
use std::collections::{BTreeMap, BTreeSet};

use crate::{
    ArgumentScope, BindingSpec, FlagName, FlagOperandMode, Form, Modifier, OptionMatchingPolicy,
    OptionPrefixPolicy, ProjectedInvocation,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedOptions {
    /// Exact decoded argv words, rather than shell-lexical flag spellings.
    pub exact_argv: bool,
    /// Keep partial known child semantics, but never approve uncertain ownership.
    pub ownership_unresolved: bool,
    pub(crate) unresolved_indices: Vec<(usize, Option<bool>)>,
    pub argument_regions: Vec<crate::BoundArgumentRegion>,
    pub scope: ArgumentScope,
    /// Actual option occurrences, excluding option operands and child argv.
    pub flags: Vec<(usize, FlagName)>,
    pub terminator: Option<usize>,
    /// Sorted non-option argv indices inside a permuted scope. None keeps the
    /// leading-prefix representation and avoids allocating for old profiles.
    pub positionals: Option<Vec<usize>>,
    /// Original argv sources that may ALSO be positionals after bounded field
    /// expansion. Bind them conservatively even if a filter owns them too.
    pub additional_positionals: Vec<usize>,
    /// A bounded expansion may leave no explicit roots. Preserve configured
    /// positional defaults alongside the union of possible explicit targets.
    pub retains_positional_default: bool,
    /// An unknown option means its arity (and hence the boundary) is unknown.
    pub error: Option<String>,
}

type Declarations = BTreeMap<String, Option<FlagOperandMode>>;

/// A native replacement can preserve an entire long-option name and equals
/// sign while leaving the value unknown. Diff's anchor operand grammar
/// interprets the suffix as one file or stdin operand.
pub fn native_diff_anchor(argument: &crate::ProjectedArg) -> Option<&'static str> {
    use caushell_types::{ImplicitInputSource, RuntimeArgumentDomain};

    if argument.implicit_input_source != Some(ImplicitInputSource::StdinData)
        || argument.node_kind != "runtime_scalar"
    {
        return None;
    }
    match argument.runtime_argument_domain.as_ref()? {
        RuntimeArgumentDomain::TextTemplate { prefix, .. }
        | RuntimeArgumentDomain::PathTemplate { prefix, .. } => {
            match prefix.split_once('=')?.0 {
                "--from-file" => Some("--from-file"),
                "--to-file" => Some("--to-file"),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn declared_options(
    profile: &crate::CommandProfile,
) -> Result<BTreeMap<String, Option<FlagOperandMode>>, String> {
    declarations(
        &profile.modifiers,
        &profile.forms,
        profile.option_matching,
        &profile.exact_option_words,
    )
}

impl ScopedOptions {
    pub(crate) fn mark_unresolved(&mut self, index: usize, may_be_control_argument: Option<bool>) {
        self.ownership_unresolved = true;
        self.unresolved_indices.push((index, may_be_control_argument));
    }

    pub(crate) fn ownership_is_leading(&self) -> bool {
        let first_positional = self
            .positionals
            .as_ref()
            .and_then(|indices| indices.first())
            .into_iter()
            .chain(&self.additional_positionals)
            .copied()
            .min()
            .unwrap_or(self.scope.end_index);
        self.flags.iter().all(|(index, _)| *index < first_positional)
            && self.terminator.is_none_or(|index| index < first_positional)
    }

    pub(crate) fn is_positional(&self, index: usize) -> bool {
        index >= self.scope.end_index
            || self
                .positionals
                .as_ref()
                .is_some_and(|indices| indices.binary_search(&index).is_ok())
    }
}

fn declarations(
    modifiers: &[Modifier],
    forms: &[Form],
    matching: OptionMatchingPolicy,
    exact_option_words: &[FlagName],
) -> Result<Declarations, String> {
    let mut flags = BTreeMap::new();
    for modifier in modifiers {
        for flag in modifier.matcher.flag_names() {
            let name = flag.as_str();
            let short = name
                .strip_prefix(['-', '+'])
                .is_some_and(|tail| tail.len() == 1 && !tail.starts_with(['-', '+']));
            let long = name.starts_with("--") && name.len() > 2 && !name.contains('=');
            let exact_word = (matching == OptionMatchingPolicy::ExactNames
                || exact_option_words.contains(flag))
                && name.starts_with(['-', '+'])
                && name.len() > 1
                && name != "--"
                && name != "++"
                && !name.contains('=')
                && !name.chars().any(|c| c.is_whitespace() || c == '\0');
            let declared_word = matching == OptionMatchingPolicy::DeclaredShortWords
                && name.starts_with('-')
                && !name.starts_with("--")
                && (1..=2).contains(&(name.len() - 1))
                && name[1..]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"@!$".contains(&c));
            if !short && !long && !exact_word && !declared_word {
                return Err(format!(
                    "leading_options: unsupported option spelling {name:?}; declare one-character short or long options"
                ));
            }
            flags.entry(flag.as_str().to_string()).or_insert(None);
        }
    }
    let mut seen = BTreeSet::new();
    for word in exact_option_words {
        let name = word.as_str();
        if !name.starts_with(['-', '+'])
            || name.starts_with("--")
            || name.starts_with("++")
            || name.len() <= 2
            || name.contains('=')
            || name.chars().any(|c| c.is_whitespace() || c == '\0')
            || !flags.contains_key(name)
            || !seen.insert(name)
        {
            return Err(format!(
                "exact_option_words must contain unique declared single-prefix option words: {name:?}"
            ));
        }
    }
    let mut add = |flag: &str, mode| -> Result<(), String> {
        if matches!(
            mode,
            FlagOperandMode::WordAttached
                | FlagOperandMode::OptionalWordAttached
                | FlagOperandMode::WordAttachedOrNextArg
        ) && (matching != OptionMatchingPolicy::ExactNames || flag.starts_with("--"))
        {
            return Err(
                "word_attached requires scoped exact_names single-prefix option words".into(),
            );
        }
        if mode == FlagOperandMode::OptionalShortOctalPrefix
            && (matching != OptionMatchingPolicy::ShortClusters
                || flag.len() != 2
                || !flag.starts_with('-'))
        {
            return Err("optional_short_octal_prefix requires a one-character short option and short_clusters matching".into());
        }
        let Some(existing) = flags.get_mut(flag) else {
            return Err(format!(
                "leading_options: option {flag:?} must be declared by a modifier"
            ));
        };
        if existing.is_some_and(|existing| existing != mode) {
            return Err(format!(
                "leading_options: conflicting operand modes for {flag:?}"
            ));
        }
        *existing = Some(mode);
        Ok(())
    };
    for modifier in modifiers {
        for parameter in &modifier.parameters {
            match &parameter.binding {
                BindingSpec::FollowingMatchedFlag { operand_mode } => {
                    for flag in modifier.matcher.flag_names() {
                        add(flag.as_str(), *operand_mode)?;
                    }
                }
                BindingSpec::FollowingFlag {
                    flag_name,
                    operand_mode,
                } => add(flag_name.as_str(), *operand_mode)?,
                _ => {
                    return Err(format!(
                        "leading_options: modifier parameter {:?} must bind an option operand",
                        parameter.name.as_str()
                    ));
                }
            }
        }
    }
    for form in forms {
        for parameter in &form.parameters {
            if let BindingSpec::FollowingFlag {
                flag_name,
                operand_mode,
            } = &parameter.binding
            {
                add(flag_name.as_str(), *operand_mode)?;
            }
        }
    }
    Ok(flags)
}

pub(crate) fn validate_declarations(
    modifiers: &[Modifier],
    forms: &[Form],
    matching: OptionMatchingPolicy,
    exact_option_words: &[FlagName],
) -> Result<(), String> {
    declarations(modifiers, forms, matching, exact_option_words).map(|_| ())
}

fn trailing_option_candidate(token: &str, words: &[FlagName], declarations: &Declarations) -> bool {
    words.iter().any(|word| {
        let name = word.as_str();
        if token == name {
            return true;
        }
        let Some(suffix) = token.strip_prefix(name).filter(|suffix| !suffix.is_empty()) else {
            return false;
        };
        let Some(Some(mode)) = declarations.get(name) else {
            return false;
        };
        if name.starts_with("--") {
            return suffix.starts_with('=');
        }
        matches!(
            mode,
            FlagOperandMode::NextArg
                | FlagOperandMode::WordAttached
                | FlagOperandMode::OptionalWordAttached
                | FlagOperandMode::WordAttachedOrNextArg
                | FlagOperandMode::OptionalNextArg
                | FlagOperandMode::InlineOrShortAttached
                | FlagOperandMode::OptionalInlineOrShortAttached
        )
    })
}

#[derive(Clone, Copy)]
enum AttachedValue<'a> {
    Single,
    Alternatives(usize, &'a [String]),
    Glob(&'a str),
}

/// Does every field keep the same option and carry only data?
fn fixed_data_attachment(
    index: usize,
    argument: &crate::ProjectedArg,
    structure: &crate::ArgumentStructure,
    declarations: &Declarations,
    modifiers: &[Modifier],
    forms: &[Form],
    matching: OptionMatchingPolicy,
    exact_option_words: &[FlagName],
    permuted: bool,
) -> bool {
    let token = argument.text.as_str();
    let single = structure.fields == crate::ArgumentFieldCount::ExactlyOne;
    if single
        && let Some((flag, _)) = token.split_once('=')
        && declarations.get(flag) == Some(&Some(FlagOperandMode::InlineOnly))
        && let Some(caushell_types::RuntimeArgumentDomain::LiteralSet { values }) =
            &argument.runtime_argument_domain
        && !values.is_empty()
        && values.iter().all(|value| value.split_once('=').is_some_and(|(key, _)| key == flag))
    {
        return option_is_value_only(
            flag, modifiers, forms, None, FlagOperandMode::InlineOnly,
            AttachedValue::Alternatives(index, values),
        );
    }
    let flag = if token.starts_with("--") {
        let Some((flag, _)) = token.split_once('=') else {
            return false;
        };
        if !structure
            .static_prefix
            .strip_prefix(flag)
            .is_some_and(|tail| tail.starts_with('='))
        {
            return false;
        }
        flag
    } else {
        if !single || matching != OptionMatchingPolicy::ShortClusters || !exact_option_words.is_empty()
        {
            return false;
        }
        let Some(flag) = token
            .get(..2)
            .filter(|flag| flag.starts_with('-') && flag.as_bytes()[1].is_ascii_alphabetic())
        else {
            return false;
        };
        if token.len() == 2
            || !structure.static_prefix.starts_with(flag)
        {
            return false;
        }
        flag
    };
    let mode = declarations.get(flag).copied().flatten();
    if !single {
        // A glob can disappear or repeat the entire --name=value word.
        return structure.fields == crate::ArgumentFieldCount::ZeroOrMore
            && structure.has_pathname_generation()
            && mode.is_some_and(|mode| {
                crate::bind::mode_allows_inline_word_operand(mode)
                    && option_is_value_only(flag, modifiers, forms, None, mode, AttachedValue::Glob(flag))
            });
    }
    if flag.starts_with("--") && mode == Some(FlagOperandMode::OptionalInlineOnly) {
        return option_is_value_only(
            flag, modifiers, forms, None, FlagOperandMode::OptionalInlineOnly, AttachedValue::Single,
        );
    }
    if !permuted {
        return false;
    }
    if mode == Some(FlagOperandMode::OptionalInlineOrShortAttached)
        && matches!(&argument.runtime_argument_domain,
            Some(caushell_types::RuntimeArgumentDomain::ArithmeticTemplate { prefix, suffix })
                if suffix.is_empty()
                    && (prefix == flag || prefix.strip_suffix('=') == Some(flag) && flag.starts_with("--")))
    {
        return option_is_value_only(
            flag, modifiers, forms, Some(crate::StructuredValueContext::NumericQuantity),
            FlagOperandMode::OptionalInlineOrShortAttached, AttachedValue::Single,
        );
    }
    mode == Some(FlagOperandMode::NextArg)
        && !structure.may_equal(flag)
        && temporal_option_is_value_only(flag, modifiers, forms)
}

pub(crate) fn temporal_option_is_value_only(
    flag: &str,
    modifiers: &[Modifier],
    forms: &[Form],
) -> bool {
    option_is_value_only(
        flag, modifiers, forms, Some(crate::StructuredValueContext::DateExpression),
        FlagOperandMode::NextArg, AttachedValue::Single,
    )
}

fn option_is_value_only(
    flag: &str,
    modifiers: &[Modifier],
    forms: &[Form],
    context: Option<crate::StructuredValueContext>,
    expected_mode: FlagOperandMode,
    value: AttachedValue<'_>,
) -> bool {
    use crate::{SelectorExpr, SelectorPredicate, SemanticType};

    // The operand varies, but dependent forms and effects must not.
    let mut owners = modifiers.iter().filter(|m| {
        m.matcher
            .flag_names()
            .iter()
            .any(|name| name.as_str() == flag)
    });
    let Some(owner) = owners.next() else {
        return false;
    };
    if owners.next().is_some()
        || owner.ends_option_scope
        || !owner.constraints.is_empty()
        || !owner.effects.is_empty()
    {
        return false;
    }
    let [parameter] = owner.parameters.as_slice() else {
        return false;
    };
    let value_only = match &parameter.semantic {
        SemanticType::PlainValue => context.is_none(),
        SemanticType::StructuredValue(value) => context == Some(value.context),
        _ => false,
    };
    if matches!(value, AttachedValue::Glob(_)) && !parameter.cardinality.is_variadic() {
        return false;
    }
    if !value_only || !matches!(
        parameter.binding,
        BindingSpec::FollowingMatchedFlag {
            operand_mode
        } if operand_mode == expected_mode
    ) || parameter.value_constraints.iter().any(|constraint| {
        expected_mode != FlagOperandMode::InlineOnly
            || !matches!(constraint, crate::ValueConstraint::RequireMatch(_))
    }) || parameter.value_projection.is_some()
        || parameter.structured_projection.is_some()
    {
        return false;
    }
    fn tests_modifier_value(
        selector: &SelectorExpr,
        owner: &Modifier,
        value: AttachedValue<'_>,
    ) -> bool {
        match selector {
            SelectorExpr::All(items) | SelectorExpr::Any(items) => {
                items.iter().any(|item| tests_modifier_value(item, owner, value))
            }
            SelectorExpr::Not(item) => tests_modifier_value(item, owner, value),
            SelectorExpr::Predicate(SelectorPredicate::HasModifierParameterMatching(id, ..)) => {
                id == &owner.id
            }
            SelectorExpr::Predicate(SelectorPredicate::HasArgumentAtMatching(index, matcher)) => {
                let AttachedValue::Alternatives(position, values) = value else { return true };
                *index == position && values.iter().any(|value| {
                    crate::bind::argument_matches_value_matcher(value, matcher)
                })
            }
            SelectorExpr::Predicate(p) => {
                let AttachedValue::Glob(flag) = value else { return false };
                match p {
                    SelectorPredicate::HasModifier(id) => id == &owner.id,
                    SelectorPredicate::HasFlag(name) | SelectorPredicate::LacksFlag(name)
                    | SelectorPredicate::HasFlagAtLeast(name, _) => name.as_str() == flag,
                    SelectorPredicate::ExactArgumentCount(_) | SelectorPredicate::NoArguments
                    | SelectorPredicate::OptionsBeforePositionals
                    | SelectorPredicate::ContiguousPositionals => true,
                    _ => false,
                }
            }
        }
    }
    !modifiers.iter().any(|m| {
        m.effects_when.as_ref().is_some_and(|c| {
            c.last_option_not_matching.is_some() || c.last_parameter_not_matching.is_some()
                || matches!(value, AttachedValue::Glob(_)) && c.unless_modifiers.contains(&owner.id)
        })
    }) && !forms.iter().any(|form| {
        tests_modifier_value(&form.selector, owner, value)
            || tests_modifier_value(&form.remaining_selector, owner, value)
            || form.parameters.iter().any(|p| {
                matches!(&p.binding,
                    BindingSpec::FollowingFlag { flag_name, .. } if flag_name.as_str() == flag
                )
            })
    })
}

/// Zip consumes the first separated pattern even if it begins with '-'.
/// Subsequent patterns end at another option or an explicit '@' delimiter.
pub(crate) fn zip_pattern_list(
    args: &[crate::ProjectedArg],
    start: usize,
    end: usize,
) -> (usize, bool, Vec<usize>) {
    if start >= end {
        return (start, false, Vec::new());
    }
    let mut next = start + 1;
    let mut unresolved = Vec::new();
    while next < end {
        let structure = crate::argument_structure(&args[next]);
        if !structure.exact && (structure.may_start_with("-") || structure.may_equal("@")) {
            unresolved.push(next);
        }
        let value = &args[next].text;
        if value == "@" {
            return (next, true, unresolved);
        }
        if value.starts_with('-') {
            break;
        }
        next += 1;
    }
    (next, false, unresolved)
}

pub(crate) fn option_value_list(
    args: &[crate::ProjectedArg],
    start: usize,
    end: usize,
    prefixes: OptionPrefixPolicy,
) -> (usize, Vec<usize>) {
    let mut unresolved = Vec::new();
    for (index, arg) in args.iter().enumerate().take(end).skip(start) {
        let structure = crate::argument_structure(arg);
        if let Some(value) = structure.exact_value() {
            if prefixes.is_option(value) || prefixes.is_terminator(value) {
                return (index, unresolved);
            }
        } else if structure.may_start_with("-")
            || prefixes == OptionPrefixPolicy::DashAndPlus && structure.may_start_with("+")
        {
            unresolved.push(index);
        }
    }
    (end, unresolved)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlyOptionRejection {
    None,
    UnknownOption,
    NoFileOperands,
}

pub(crate) fn scan_leading_options(
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    subcommands: &[crate::SubcommandNode],
    modifiers: &[Modifier],
    forms: &[Form],
    matching: OptionMatchingPolicy,
    prefixes: OptionPrefixPolicy,
    permuted: bool,
    forwards_unknown_flags: bool,
    positional_prefix: Option<usize>,
    operand_matcher: Option<&crate::OptionOperandMatcher>,
    exact_option_words: &[FlagName],
    trailing_option_words: &[FlagName],
    dash_dash_before_operand: bool,
    early_option_rejection: EarlyOptionRejection,
) -> ScopedOptions {
    let mut result = ScopedOptions {
        exact_argv: false,
        ownership_unresolved: false,
        unresolved_indices: Vec::new(),
        argument_regions: Vec::new(),
        scope: ArgumentScope::new(scope.start_index, scope.start_index),
        flags: Vec::new(),
        terminator: None,
        positionals: (permuted || !trailing_option_words.is_empty()).then(Vec::new),
        additional_positionals: Vec::new(),
        retains_positional_default: false,
        error: None,
    };
    let declarations = match declarations(modifiers, forms, matching, exact_option_words) {
        Ok(flags) => flags,
        Err(error) => {
            result.error = Some(error);
            return result;
        }
    };
    let mut index = scope.start_index;
    let mut trailing = false;
    let mut positional_list_closed = false;
    let mut forwarded_value_expected = false;
    let ends_scope: BTreeSet<_> = modifiers
        .iter()
        .filter(|m| m.ends_option_scope)
        .flat_map(|m| m.matcher.flag_names())
        .map(|flag| flag.as_str())
        .collect();
    while index < scope.end_index {
        if permuted
            && !trailing
            && positional_prefix.is_none()
            && operand_matcher.is_none()
            && projection.command_name.as_deref() == Some("diff")
            && let Some(flag) = native_diff_anchor(&projection.args[index])
            && declarations.get(flag) == Some(&Some(FlagOperandMode::NextArg))
            && !ends_scope.contains(flag)
        {
            result.flags.push((index, FlagName::new(flag)));
            index += 1;
            result.scope.end_index = index;
            continue;
        }
        let structure = crate::argument_structure(&projection.args[index]);
        if !structure.exact {
            // Quotes certify at most field width, not native option ownership.
            // Keep known effects, but do not bless a tail that may introduce
            // another option or a terminator. A proven data prefix is distinct
            // from an unbounded runtime list.
            let may_be_an_option = structure.may_start_with("-")
                || prefixes == OptionPrefixPolicy::DashAndPlus && structure.may_start_with("+");
            // For an opted-in native parser, the supported positional layout
            // overapproximates all effectful parses when every option-shaped
            // spelling is rejected before any effects. Never treat a possible
            // terminator, long-option abbreviation, or short option as such.
            let positional_or_rejected = permuted
                && prefixes != OptionPrefixPolicy::DashAndPlus
                && structure.fields == crate::ArgumentFieldCount::ExactlyOne
                && match early_option_rejection {
                    EarlyOptionRejection::None => false,
                    EarlyOptionRejection::NoFileOperands => true,
                    EarlyOptionRejection::UnknownOption => !structure.may_start_with("--")
                        && declarations.keys().all(|flag| {
                            flag.starts_with("--")
                                || flag.get(..2).is_some_and(|prefix| !structure.may_start_with(prefix))
                        }),
                };
            if may_be_an_option
                && !positional_or_rejected
                && !(!trailing
                    && positional_prefix.is_none()
                    && operand_matcher.is_none()
                    && fixed_data_attachment(
                        index,
                        &projection.args[index],
                        &structure,
                        &declarations,
                        modifiers,
                        forms,
                        matching,
                        exact_option_words,
                        permuted,
                    ))
            {
                result.mark_unresolved(index, Some(true));
            }
            // A non-option batch can end the leading option phase without
            // knowing its length. Its disappearance matters only if later
            // words could then become options/terminators instead of data.
            if !permuted
                && structure.fields != crate::ArgumentFieldCount::ExactlyOne
                && projection.args[index + 1..scope.end_index]
                    .iter()
                    .any(|arg| {
                        let later = crate::argument_structure(arg);
                        later.may_start_with("-")
                            || prefixes == OptionPrefixPolicy::DashAndPlus
                                && later.may_start_with("+")
                    })
            {
                result.mark_unresolved(index, Some(may_be_an_option));
            }
        }
        if positional_prefix.is_some() {
            // This grammar's boundary is counted in actual argv fields, not
            // source words. Dynamic option words/field width cannot certify it.
            if !structure.exact {
                result.mark_unresolved(index, None);
            }
        }
        let token = projection.args[index].text.as_str();
        if prefixes.is_terminator(token) {
            if dash_dash_before_operand {
                // Info-ZIP carries a minus into the next leading option.
                // With a plain archive operand next, option scanning ends
                // before the minus can affect any option.
                let next = index + 1;
                if trailing
                    || !structure.exact
                    || next == scope.end_index
                    || !crate::argument_structure(&projection.args[next]).exact
                    || projection.args[next].text.is_empty()
                    || projection.args[next].text.starts_with('-')
                {
                    result.error = Some("unsupported standalone -- placement".into());
                    break;
                }
                result.terminator = Some(index);
                index = next;
                result.scope.end_index = index;
                continue;
            }
            if permuted && result.error.is_some() {
                // A preceding unknown arity may consume this word as data.
                // Retain hazards in either possible tail; do not certify a
                // terminator or treat the following words as proven operands.
                index += 1;
                result.scope.end_index = index;
                continue;
            }
            result.terminator = Some(index);
            result.scope.end_index = if forwards_unknown_flags { scope.end_index } else { index + 1 };
            return result;
        }
        if !prefixes.is_option(token)
            || (trailing && !trailing_option_candidate(token, trailing_option_words, &declarations))
            || operand_matcher.is_some_and(|grammar| match &grammar.regex {
                Some(regex) => regex
                    .regex()
                    .find(token)
                    .is_some_and(|m| m.start() == 0 && m.end() == token.len()),
                None => crate::bind::argument_matches_value_matcher(token, &grammar.matcher),
            })
        {
            if positional_list_closed {
                if !std::mem::take(&mut forwarded_value_expected) {
                    result.scope.end_index = scope.end_index;
                    break;
                }
                index += 1;
                result.scope.end_index = index;
                continue;
            }
            if let Some(positionals) = &mut result.positionals {
                // A declared subcommand owns the rest of the forwarded arguments.
                if forwards_unknown_flags
                    && positionals.is_empty()
                    && crate::bind::find_subcommand_node(subcommands, token).is_some()
                {
                    break;
                }
                if positional_prefix.is_some_and(|limit| positionals.len() >= limit) {
                    break;
                }
                positionals.push(index);
                // Later words use only the declared trailing vocabulary.
                // They never restart the leading operation-mode grammar.
                trailing |= !trailing_option_words.is_empty();
                index += 1;
                result.scope.end_index = index;
                continue;
            }
            break;
        }
        positional_list_closed |= forwards_unknown_flags
            && result.positionals.as_ref().is_some_and(|items| !items.is_empty());
        forwarded_value_expected = false;
        let mut token_flags = Vec::new();
        let mode_and_inline = if token.starts_with("--") {
            let (name, inline) = token
                .split_once('=')
                .map_or((token, None), |(name, value)| (name, Some(value)));
            match declarations.get(name) {
                Some(mode) => {
                    token_flags.push(FlagName::new(name));
                    Ok((*mode, inline.is_some(), false))
                }
                None => Err(format!("unknown leading option {name:?}")),
            }
        } else if matching == OptionMatchingPolicy::ExactNames
            || exact_option_words.iter().any(|name| name.as_str() == token)
        {
            match declarations.get(token) {
                Some(mode) => {
                    token_flags.push(FlagName::new(token));
                    Ok((*mode, false, true))
                }
                None => {
                    // Exact single-prefix option words may own an explicitly
                    // declared =VALUE operand, just like long options. Do not
                    // reinterpret their suffix as short-option clusters.
                    if let Some((name, _)) = token.split_once('=')
                        && let Some(mode) = declarations.get(name)
                        && matches!(
                            mode,
                            Some(
                                FlagOperandMode::EqualsOrNextArg
                                    | FlagOperandMode::ValueList
                                    | FlagOperandMode::InlineOnly
                                    | FlagOperandMode::OptionalInlineOnly
                                    | FlagOperandMode::InlineOrShortAttached
                                    | FlagOperandMode::OptionalInlineOrShortAttached
                            )
                        )
                    {
                        token_flags.push(FlagName::new(name));
                        Ok((*mode, true, false))
                    } else {
                        // An explicit attached grammar may extend only its own
                        // declared word. Exact flag-only names win above; among
                        // attached words the longest declaration owns the suffix.
                        let matched = declarations
                            .iter()
                            .filter(|(name, mode)| {
                                matches!(
                                    mode,
                                    Some(
                                        FlagOperandMode::WordAttached
                                            | FlagOperandMode::OptionalWordAttached
                                            | FlagOperandMode::WordAttachedOrNextArg
                                    )
                                ) && token.starts_with(name.as_str())
                                    && token.len() > name.len()
                            })
                            .max_by_key(|(name, _)| name.len());
                        match matched {
                            Some((name, mode)) => {
                                token_flags.push(FlagName::new(name));
                                Ok((*mode, true, true))
                            }
                            None => Err(format!("unknown leading option {token:?}")),
                        }
                    }
                }
            }
        } else {
            let mut mode = None;
            let mut inline = false;
            let mut error = None;
            let mut offset = 1;
            while offset < token.len() {
                let ch = token[offset..]
                    .chars()
                    .next()
                    .expect("nonempty short option suffix");
                let name = if matching == OptionMatchingPolicy::DeclaredShortWords {
                    declarations
                        .keys()
                        .filter(|name| {
                            !name.starts_with("--")
                                && name.starts_with(&token[..1])
                                && token[offset..].starts_with(&name[1..])
                        })
                        .max_by_key(|name| name.len())
                        .cloned()
                        .unwrap_or_else(|| format!("{}{ch}", &token[..1]))
                } else {
                    format!("{}{ch}", &token[..1])
                };
                let Some(flag_mode) = declarations.get(&name) else {
                    error = Some(format!("unknown leading option {name:?} in {token:?}"));
                    break;
                };
                if *flag_mode == Some(FlagOperandMode::OptionalShortOctalPrefix)
                    && token_flags.contains(&FlagName::new(&name))
                {
                    error = Some(format!(
                        "repeated numeric-prefix option {name:?} in one short token is unresolved"
                    ));
                    break;
                }
                token_flags.push(FlagName::new(&name));
                offset += name.len() - 1;
                if ends_scope.contains(name.as_str()) && flag_mode.is_none() {
                    break;
                }
                if flag_mode.is_some() {
                    if *flag_mode == Some(FlagOperandMode::OptionalShortOctalPrefix) {
                        offset += octal_prefix_len(&token[offset..]);
                        continue;
                    }
                    mode = *flag_mode;
                    inline = offset < token.len();
                    break;
                }
            }
            error.map_or(Ok((mode, inline, true)), Err)
        };
        let (mode, inline, short) = match mode_and_inline {
            Ok(parsed) => parsed,
            Err(_) if forwards_unknown_flags && structure.exact && token_flags.is_empty() => {
                positional_list_closed = true;
                forwarded_value_expected = !token.contains('=');
                index += 1;
                result.scope.end_index = index;
                continue;
            }
            Err(error) => {
                // Even if the later member's arity is unknown, earlier
                // decoded members of this cluster are confirmed options.
                if !token_flags.is_empty() {
                    result
                        .flags
                        .extend(token_flags.into_iter().map(|name| (index, name)));
                    result.scope.end_index = index + 1;
                }
                result.error.get_or_insert(error);
                if permuted {
                    // Recover only possible modifier effects in a permuted
                    // argv grammar. An unknown option's arity cannot certify
                    // ownership, but must not erase later declared hazards.
                    // The original error still prevents complete analysis
                    // and all namespace/operand ownership certificates.
                    result.mark_unresolved(index, Some(true));
                    index += 1;
                    result.scope.end_index = index;
                    continue;
                }
                break;
            }
        };
        // Exact-word precedence still applies. A longer declared word may
        // resemble an allowed short option plus an attached value, but must
        // not escape the trailing vocabulary after canonical decoding.
        if trailing
            && token_flags
                .iter()
                .any(|flag| !trailing_option_words.contains(flag))
        {
            result
                .positionals
                .as_mut()
                .expect("trailing positional map")
                .push(index);
            index += 1;
            result.scope.end_index = index;
            continue;
        }
        if inline
            && (mode.is_none()
                || matches!(mode, Some(FlagOperandMode::SecondArg))
                || (short
                    && !matches!(
                        mode,
                        Some(
                            FlagOperandMode::NextArg
                                | FlagOperandMode::ValueList
                                | FlagOperandMode::ZipPatternList
                                | FlagOperandMode::WordAttached
                                | FlagOperandMode::OptionalWordAttached
                                | FlagOperandMode::WordAttachedOrNextArg
                                | FlagOperandMode::OptionalNextArg
                                | FlagOperandMode::InlineOrShortAttached
                                | FlagOperandMode::OptionalInlineOrShortAttached
                        )
                    )))
        {
            result
                .error
                .get_or_insert_with(|| format!("unsupported inline operand in {token:?}"));
            if permuted {
                result.mark_unresolved(index, Some(true));
                index += 1;
                result.scope.end_index = index;
                continue;
            }
            break;
        }
        let mut list_delimiter = false;
        let extra = if inline {
            0
        } else if mode == Some(FlagOperandMode::ValueList) {
            let (end, unresolved) =
                option_value_list(&projection.args, index + 1, scope.end_index, prefixes);
            for index in unresolved {
                result.mark_unresolved(index, Some(true));
            }
            end - index - 1
        } else {
            match mode {
                Some(
                    FlagOperandMode::NextArg
                    | FlagOperandMode::EqualsOrNextArg
                    | FlagOperandMode::NextPositional
                    | FlagOperandMode::WordAttachedOrNextArg,
                ) => 1,
                Some(FlagOperandMode::ZipPatternList) => {
                    let (end, delimiter, unresolved) =
                        zip_pattern_list(&projection.args, index + 1, scope.end_index);
                    for index in unresolved {
                        result.mark_unresolved(index, Some(true));
                    }
                    list_delimiter = delimiter;
                    (end - index - 1).max(1)
                }
                Some(FlagOperandMode::OptionalNextArg) => usize::from(
                    index + 1 < scope.end_index
                        && projection.args.get(index + 1).is_some_and(|arg| {
                            !prefixes.is_option(&arg.text) && !prefixes.is_terminator(&arg.text)
                        }),
                ),
                Some(FlagOperandMode::SecondArg) => 2,
                Some(FlagOperandMode::NextPositionalAfterDashDash) => {
                    if projection
                        .args
                        .get(index + 1)
                        .is_some_and(|arg| arg.text == "--")
                    {
                        2
                    } else {
                        1
                    }
                }
                _ => 0,
            }
        };
        let ends = token_flags
            .iter()
            .any(|flag| ends_scope.contains(flag.as_str()));
        result
            .flags
            .extend(token_flags.into_iter().map(|name| (index, name)));
        if index + extra >= scope.end_index
            || mode == Some(FlagOperandMode::ValueList) && !inline && extra == 0
        {
            result.scope.end_index = scope.end_index;
            result.error = Some(format!("missing operand for {token:?}"));
            return result;
        }
        // Consuming one source token does not prove consuming one argv word.
        // A disappearing/multi-field operand can expose following words as
        // controls, even for grammars without a positional-prefix boundary.
        for operand in index + 1..index + 1 + extra {
            if crate::argument_structure(&projection.args[operand]).fields != crate::ArgumentFieldCount::ExactlyOne {
                result.mark_unresolved(operand, None);
            }
        }
        if mode == Some(FlagOperandMode::OptionalNextArg) && extra == 1 {
            let operand = crate::argument_structure(&projection.args[index + 1]);
            if !operand.exact
                && (operand.may_start_with("-")
                    || prefixes == OptionPrefixPolicy::DashAndPlus && operand.may_start_with("+"))
            {
                result.mark_unresolved(index + 1, Some(true));
            }
        }
        // After a gap, a preceding option may consume the apparent owner of
        // the next value. Scan those argv words as possible controls too. A
        // known operand/terminator before the gap keeps its exact boundary.
        index += if result.error.is_some() {
            1
        } else {
            1 + extra + usize::from(list_delimiter)
        };
        result.scope.end_index = index;
        if ends {
            if forwards_unknown_flags {
                result.scope.end_index = scope.end_index;
            }
            return result;
        }
    }
    result
}

pub(crate) fn octal_prefix_len(value: &str) -> usize {
    value
        .bytes()
        .take_while(|ch| matches!(ch, b'0'..=b'7'))
        .count()
}
