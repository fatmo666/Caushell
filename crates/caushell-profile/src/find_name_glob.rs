//! Bind variable-width Bash name patterns without inventing find argv bytes.
use crate::{
    ArgumentFieldCount, BoundInvocation, CommandProfile, EffectKind, InvocationSelection,
    ProfileSourceKind, ProjectedInvocation, argument_structure, bind_invocation,
    native_find_expression, select_invocation,
};
use caushell_types::{ShellKind, StreamRecordEncoding};

pub(crate) fn bind_find_name_globs<'a>(
    profile: &'a CommandProfile,
    argv: &ProjectedInvocation,
    patterns_do_not_disappear: bool,
) -> Option<(InvocationSelection<'a>, BoundInvocation)> {
    if profile.primary_name() != "find"
        || profile.trust.source != ProfileSourceKind::BuiltIn
        || !patterns_do_not_disappear
        || argv.shell_kind != ShellKind::Bash
        || argv.args.len() > 32
    {
        return None;
    }
    let root = argument_structure(argv.args.first()?)
        .exact_value()?
        .to_owned();
    // Keep the output rooted at a literal starting path. Exclude
    // roots with parent components, option spellings, and implicit lookup.
    if root.is_empty()
        || root.starts_with('-')
        || root.split('/').any(|part| part == "..")
        || !root
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
    {
        return None;
    }

    let mut representative = argv.clone();
    let mut words = vec![root];
    let mut glob_indices = Vec::new();
    for (index, arg) in argv.args.iter().enumerate().skip(1) {
        let shape = argument_structure(arg);
        let pattern_operand = words.last().is_some_and(|prev| prev == "-name")
            && index
                .checked_sub(1)
                .is_some_and(|previous| !glob_indices.contains(&previous));
        let word = if pattern_operand {
            if let Some(value) = shape.exact_value() {
                // Keep exact patterns separate from this variable-width grammar.
                // An exact option spelling is not a pattern operand here.
                if !glob_cannot_be_control(value, false) {
                    return None;
                }
                value.to_owned()
            } else {
                if arg.quoted
                    || arg.runtime_data
                    || arg.implicit_input_source.is_some()
                    || shape.fields != ArgumentFieldCount::ZeroOrMore
                    || !shape.has_pathname_generation()
                    || !glob_cannot_be_control(&arg.text, true)
                {
                    return None;
                }
                glob_indices.push(index);
                let representative_arg = &mut representative.args[index];
                representative_arg.runtime_data = true;
                representative_arg.lexical_field_prefix = None;
                arg.text.clone()
            }
        } else {
            let value = shape.exact_value()?;
            if !matches!(
                value,
                "-name" | "-or" | "-o" | "-and" | "-a" | "(" | ")" | "-print0"
            ) {
                return None;
            }
            value.to_owned()
        };
        words.push(word);
    }
    if glob_indices.is_empty() || glob_indices.len() > 9 || words.last()?.as_str() != "-print0" {
        return None;
    }

    // Parse the layout with one field per glob. Additional fields cannot
    // be expression controls, and the shell evidence excludes zero fields.
    let parsed = native_find_expression::parse(&words, false).ok()?;
    if parsed.roots != words[..1]
        || parsed.expression.follows_symlinks()
        || parsed.expression.record_encoding() != StreamRecordEncoding::Nul
    {
        return None;
    }
    let selection = select_invocation(profile, &representative).ok()?;
    let mut bound = bind_invocation(profile, &representative, &selection);
    if bound.operation_semantics_unresolved
        || !bound.residuals.is_empty()
        || !bound.argument_regions.is_empty()
        || bound.stdout_records.is_none()
        || !bound
            .effects
            .iter()
            .all(|effect| effect.kind == EffectKind::ReadPath)
    {
        return None;
    }
    for parameter in &mut bound.bound_parameters {
        for value in &mut parameter.values {
            if let crate::BoundValue::Argument {
                span,
                materialization,
                ownership,
                ..
            } = value
                && glob_indices
                    .iter()
                    .any(|index| &argv.args[*index].span == span)
            {
                *materialization = crate::BoundArgumentMaterialization::Literal;
                *ownership = crate::ArgumentOwnership::Unproven;
            }
        }
    }
    // Exact record observation cannot use representative glob words. Retain
    // only the proven path bound, separately from stdout records.
    bound.stdout_records = None;
    bound.find_name_glob_root = Some(words.remove(0));
    Some((selection, bound))
}

fn glob_cannot_be_control(word: &str, pathname_glob: bool) -> bool {
    if word.is_empty()
        || !word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-*".contains(&b))
        || pathname_glob != word.contains('*')
    {
        return false;
    }
    if word.as_bytes()[0].is_ascii_alphanumeric() || word.starts_with('_') {
        // This literal prefix rules out leading options and punctuation.
        return true;
    }
    // GNU find expression names contain no file extension. In particular the
    // parameterized -newerXY spelling admits only single-letter selectors.
    // A literal extension on EVERY expanded field excludes expression controls.
    word.starts_with("*.") && word[2..].bytes().all(|b| b.is_ascii_alphanumeric()) && word.len() > 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InvocationRuntimeContext, ProfileRegistry, project_invocation};

    fn output(command: &str, patterns_do_not_disappear: bool) -> Option<String> {
        let registry = ProfileRegistry::built_in().unwrap();
        let parsed = caushell_parse::parse_command(command, ShellKind::Bash).unwrap();
        let projection = project_invocation(
            &parsed.commands[0],
            InvocationRuntimeContext::new().with_shell_kind(ShellKind::Bash),
        );
        let profile = registry.lookup("find").profile.unwrap();
        let (_, bound) = bind_find_name_globs(profile, &projection, patterns_do_not_disappear)?;
        assert!(bound.stdout_records.is_none());
        assert!(
            bound
                .effects
                .iter()
                .all(|effect| effect.kind == EffectKind::ReadPath)
        );
        bound.find_name_glob_root
    }


    #[test]
    fn pathname_evidence_controls_find_record_bounds() {
        for (command, root) in [
            ("find fixture/ -name fixture-* -print0", "fixture/"),
            (r"find . \( -name *.one -or -name *.two \) -print0", "."),
        ] {
            assert_eq!(output(command, true).as_deref(), Some(root), "{command}");
            assert!(output(command, false).is_none(), "{command}");
        }
    }

    #[test]
    fn symbolic_find_binding_requires_protected_grammar_and_path_spellings() {
        for command in [
            "find fixture/ -name * -print0",
            "find fixture/ -name *.demo -print",
            "find fixture/ -name *.demo -printf '%p'",
            "find fixture/ -name *.demo second.demo -print0",
        ] {
            assert!(output(command, true).is_none(), "{command}");
        }
    }
}
