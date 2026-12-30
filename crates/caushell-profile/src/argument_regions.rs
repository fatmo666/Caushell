//! Opt-in argv ownership. No command names or runtime inspection are used.
use std::{borrow::Cow, collections::BTreeMap};

use crate::{
    ArgumentFieldCount, ArgumentRegion, ArgumentScope, BindingSpec, FlagName, FlagOperandMode,
    Form, Modifier, ProjectedArg, ProjectedInvocation, ScopedOptions, argument_structure,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundArgumentRegion {
    pub id: String,
    pub start_index: usize,
    pub command_index: usize,
    /// Exclusive end of the child argv; points at its delimiter.
    pub end_index: usize,
}

pub(crate) fn argv_value(arg: &ProjectedArg) -> Option<Cow<'_, str>> {
    if arg.native_region_field.is_some() {
        None
    } else if arg.runtime_data {
        Some(Cow::Borrowed(&arg.text))
    } else {
        let structure = argument_structure(arg);
        structure
            .exact
            .then_some(Cow::Owned(structure.static_prefix))
    }
}

pub(crate) fn operand_declarations(
    modifiers: &[Modifier],
    forms: &[Form],
) -> Result<BTreeMap<String, Option<FlagOperandMode>>, String> {
    let mut options = BTreeMap::new();
    for modifier in modifiers {
        for flag in modifier.matcher.flag_names() {
            options.entry(flag.as_str().to_string()).or_insert(None);
        }
    }
    let mut add = |flag: &str, mode| -> Result<(), String> {
        let previous = options.entry(flag.into()).or_insert(None);
        if previous.is_some_and(|previous| previous != mode) {
            return Err(format!(
                "argument_regions: conflicting operand modes for {flag:?}"
            ));
        }
        *previous = Some(mode);
        // Region grammars use exact option words and immediate argv operands.
        if !matches!(
            mode,
            FlagOperandMode::NextArg | FlagOperandMode::SecondArg | FlagOperandMode::FirstOfTwoArgs
        ) {
            return Err(format!(
                "argument_regions: unsupported operand mode for {flag:?}"
            ));
        }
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
                    return Err(
                        "argument_regions: modifier parameters must bind option operands".into(),
                    );
                }
            }
        }
    }
    for parameter in forms.iter().flat_map(|form| &form.parameters) {
        if let BindingSpec::FollowingFlag {
            flag_name,
            operand_mode,
        } = &parameter.binding
        {
            add(flag_name.as_str(), *operand_mode)?;
        }
    }
    Ok(options)
}

pub(crate) fn scan(
    projection: &ProjectedInvocation,
    scope: ArgumentScope,
    regions: &[ArgumentRegion],
    modifiers: &[Modifier],
    forms: &[Form],
    vocabulary: Option<&crate::ArgumentControlVocabulary>,
) -> ScopedOptions {
    let mut result = ScopedOptions {
        exact_argv: true,
        ownership_unresolved: false,
        unresolved_indices: Vec::new(),
        scope,
        flags: Vec::new(),
        terminator: None,
        positionals: Some(Vec::new()),
        additional_positionals: Vec::new(),
        retains_positional_default: false,
        argument_regions: Vec::new(),
        error: None,
    };
    let declarations = match operand_declarations(modifiers, forms) {
        Ok(declarations) => declarations,
        Err(error) => {
            result.error = Some(error);
            return result;
        }
    };
    let mut index = scope.start_index;
    let mut uncertain_operands = Vec::new();
    let mut expression_closed = false;
    while index < scope.end_index {
        let Some(value) = argv_value(&projection.args[index]) else {
            let structure = argument_structure(&projection.args[index]);
            // Unknown path data is not an unknown control surface. Only use
            // per-field bounds: unquoted splitting has no such prefix proof.
            if structure.fields == ArgumentFieldCount::Unknown {
                result.mark_unresolved(index, None);
            } else if crate::argument_ownership::may_be_unmodeled_control(
                &structure,
                vocabulary,
                expression_closed,
            )
                || declarations.keys().any(|flag| structure.may_equal(flag))
                || regions.iter().any(|region| {
                    region
                        .start_flags
                        .iter()
                        .any(|flag| structure.may_equal(flag))
                })
            {
                result.mark_unresolved(index, Some(true));
            }
            result.positionals.as_mut().unwrap().push(index);
            index += 1;
            continue;
        };
        if let Some(region) = regions
            .iter()
            .find(|r| r.start_flags.iter().any(|f| f == value.as_ref()))
        {
            result.flags.push((index, FlagName::new(value.as_ref())));
            let mut end = index + 1;
            while end < scope.end_index {
                if let Some(field) = projection.args[end].native_region_field {
                    // The child may see different argv layouts. The outer
                    // owner is stable only if none can end this region.
                    if end == index + 1 {
                        result.mark_unresolved(end, None);
                    } else if region.terminators.iter().any(|t| field.may_equal(&t.value)) {
                        result.mark_unresolved(end, Some(true));
                    }
                    end += 1;
                    continue;
                }
                let Some(word) = argv_value(&projection.args[end]) else {
                    let structure = argument_structure(&projection.args[end]);
                    // A pathname expansion inside the child argv can vary
                    // in width without moving an action boundary. Child
                    // option and effect checks still see the original word.
                    let bounded_pathnames = structure.fields == ArgumentFieldCount::ZeroOrMore
                        && structure.has_pathname_generation()
                        && !structure.may_start_with("-")
                        && !structure.may_start_with("+")
                        && region.terminators.iter().all(|t| !structure.may_equal(&t.value));
                    if end == index + 1
                        || (structure.fields != ArgumentFieldCount::ExactlyOne && !bounded_pathnames)
                    {
                        result.mark_unresolved(end, None);
                    } else if region.terminators.iter().any(|terminator| {
                        structure.may_equal(&terminator.value)
                            && terminator.preceding.as_ref().is_none_or(|preceding| {
                                let previous = &projection.args[end - 1];
                                // A nonexact previous word can disappear, so
                                // the earlier native argv may still qualify.
                                argv_value(previous).is_none_or(|value| value.as_ref() == preceding)
                            })
                    }) {
                        // If this field actually terminates the action, its
                        // successor is parsed as an expression primary. A
                        // declared syntax error there prevents traversal and
                        // dispatch. The surviving layout still owns this
                        // field and audits it through the child profile.
                        let rejects_early_end = vocabulary.is_some_and(|vocabulary| {
                            vocabulary.rejects_positionals_after_action
                                && end + 1 < scope.end_index
                                && argv_value(&projection.args[end + 1]).is_some_and(|next| {
                                    invalid_positional_primary(&next, &declarations, regions)
                                })
                        });
                        if !rejects_early_end {
                            result.mark_unresolved(end, Some(true));
                        }
                    }
                    end += 1;
                    continue;
                };
                let mut terminates = false;
                for t in &region.terminators {
                    if t.value != word.as_ref() {
                        continue;
                    }
                    let Some(preceding) = &t.preceding else {
                        terminates = true;
                        break;
                    };
                    if end > index + 1 {
                        if let Some(previous) = argv_value(&projection.args[end - 1]) {
                            terminates |= previous.as_ref() == preceding;
                        } else {
                            let previous = argument_structure(&projection.args[end - 1]);
                            if previous.fields != ArgumentFieldCount::ExactlyOne {
                                result.mark_unresolved(end - 1, None);
                            } else if previous.may_equal(preceding) {
                                result.mark_unresolved(end - 1, Some(true));
                            }
                        }
                    }
                }
                if terminates {
                    break;
                }
                end += 1;
            }
            if result.error.is_some() {
                break;
            }
            if end == scope.end_index || end == index + 1 {
                result.error = Some(format!(
                    "argument_regions: missing child or terminator for {:?} at {index}",
                    region.id
                ));
                break;
            }
            result.argument_regions.push(BoundArgumentRegion {
                id: region.id.clone(),
                start_index: index,
                command_index: index + 1,
                end_index: end,
            });
            index = end + 1;
            continue;
        }
        if let Some(mode) = declarations.get(value.as_ref()) {
            result.flags.push((index, FlagName::new(value.as_ref())));
            expression_closed |= vocabulary.is_some_and(|v| {
                v.positional_boundary_words
                    .iter()
                    .any(|word| word == value.as_ref())
            });
            let operands = match mode {
                None => 0,
                Some(FlagOperandMode::SecondArg | FlagOperandMode::FirstOfTwoArgs) => 2,
                Some(_) => 1,
            };
            if index + operands >= scope.end_index {
                result.error = Some(format!("argument_regions: missing operand for {value:?}"));
                break;
            }
            index += operands + 1;
            // An owned single field may have any value, including flags.
            for operand in index - operands..index {
                if argument_structure(&projection.args[operand]).fields != ArgumentFieldCount::ExactlyOne {
                    uncertain_operands.push(operand);
                }
            }
            continue;
        }
        if value.starts_with('-') && value.len() > 1 {
            if let Some(tail) = value.strip_prefix('-')
                && vocabulary.is_some_and(|v| {
                    v.operand_free_short_clusters.iter().any(|letters| {
                        !tail.is_empty() && tail.chars().all(|c| letters.contains(c))
                    })
                })
            {
                // Retain each member's semantics (not just the final flag).
                // Validation excludes any member with an argv operand.
                for flag in tail.chars() {
                    result
                        .flags
                        .push((index, FlagName::new(format!("-{flag}"))));
                }
                index += 1;
                continue;
            }
            result.error = Some(format!(
                "argument_regions: undeclared outer option {value:?}; operand ownership unknown"
            ));
            break;
        }
        result.positionals.as_mut().unwrap().push(index);
        index += 1;
    }
    if !uncertain_operands.is_empty() {
        // Only attempt the extra proof for bounded operand-width uncertainty.
        // Existing unknown controls/children and scanner errors keep their
        // fallback; no second scanner on the common exact-argv path.
        if result.error.is_none() && !result.ownership_unresolved
            && let Some(coverage) = crate::argument_ownership::covered_positionals(
                projection,
                &result,
                &declarations,
                regions,
                modifiers,
                forms,
                vocabulary,
            )
        {
            result.additional_positionals = coverage.additional;
            result.retains_positional_default = coverage.retains_default;
        } else {
            for index in uncertain_operands {
                result.mark_unresolved(index, None);
            }
        }
    }
    result
}

fn invalid_positional_primary(
    word: &str,
    declarations: &BTreeMap<String, Option<FlagOperandMode>>,
    regions: &[ArgumentRegion],
) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && !matches!(word, "!" | "(" | ")" | "," | "+" | ";")
        && !declarations.contains_key(word)
        && !regions.iter().any(|region| region.start_flags.iter().any(|flag| flag == word))
}
