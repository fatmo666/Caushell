use crate::{
    ArgumentFieldCount, CommandProfile, EnvironmentValueRef, ExecutionEnvironment,
    MaterializedProjectedInvocation, OptionEnvironmentSyntax, ProjectedArg, ProjectedArgKind,
    SessionBindings, SessionValue, ValueMaterialization, argument_structure,
};

pub fn option_environment_observation(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    bindings: &SessionBindings,
) -> Option<(caushell_types::ShellEnvironmentSnapshot, bool)> {
    let input = profile.option_environment.as_ref()?;
    let environment = ExecutionEnvironment::for_command(bindings, command);
    Some((environment.observation(&input.name), environment.prefix_value(&input.name).is_some()))
}

pub fn option_environment_observations(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    bindings: &SessionBindings,
) -> Vec<(caushell_types::ShellEnvironmentSnapshot, bool)> {
    let Some(input) = &profile.option_environment else {
        return Vec::new();
    };
    let environment = ExecutionEnvironment::for_command(bindings, command);
    input.names().map(|name| {
        (environment.observation(name), environment.prefix_value(name).is_some())
    }).collect()
}

pub(crate) fn prepare(
    profile: &CommandProfile,
    command: &caushell_parse::CommandFact,
    environment: &ExecutionEnvironment<'_>,
    projection: &mut MaterializedProjectedInvocation,
) -> Result<(), String> {
    let Some(input) = &profile.option_environment else {
        return Ok(());
    };
    if input.syntax == OptionEnvironmentSyntax::Javac {
        return prepend_javac_options(input, command, environment, projection);
    }
    if input.syntax == OptionEnvironmentSyntax::Bzip2 {
        let mut args = Vec::new();
        for name in input.names() {
            let observation = environment.observation(name);
            match observation.value {
                caushell_types::ShellEnvironmentValue::Absent => continue,
                caushell_types::ShellEnvironmentValue::Unknown => {
                    if environment.names().any(|key| key == name) {
                        return Err(format!("{name} option bytes are unresolved"));
                    }
                }
                caushell_types::ShellEnvironmentValue::Present { value } => {
                    if value.len() > 65_536 || !value.is_ascii() || value.contains('\0') {
                        return Err(format!("{name} option syntax is unsupported"));
                    }
                    for word in value.split(|ch: char| ch.is_ascii_whitespace() || ch == '\x0b')
                        .filter(|word| !word.is_empty())
                    {
                        // Native bzip2 caps individual environment argument
                        // lengths. Decline all spellings near that bound.
                        if word.len() > 1000 || args.len() >= 4096 {
                            return Err(format!("{name} option syntax exceeds its budget"));
                        }
                        args.push(native_arg(word, &command.span));
                    }
                }
            }
        }
        if args.is_empty() {
            return Ok(());
        }
        let mut native_environment = projection.invocation.clone();
        native_environment.args = args;
        let ownership = crate::root_option_ownership(profile, &native_environment)
            .ok_or("bzip2 environment option grammar is unavailable")?;
        if ownership.ownership_unresolved
            || ownership.error.is_some()
            || ownership.terminator.is_some()
            || ownership.positionals.as_ref().is_some_and(|args| !args.is_empty())
            || !ownership.additional_positionals.is_empty()
        {
            return Err("bzip2 environment contains unresolved options or operands".into());
        }
        args = native_environment.args;
        if args.len() + projection.invocation.args.len() > 4096
            || args.iter().chain(&projection.invocation.args).map(|arg| arg.text.len()).sum::<usize>() > 65_536
        {
            return Err("effective option argv exceeds its budget".into());
        }
        let mut resolutions = vec![ValueMaterialization::Static; args.len()];
        args.append(&mut projection.invocation.args);
        resolutions.append(&mut projection.arg_resolutions);
        projection.invocation.args = args;
        projection.arg_resolutions = resolutions;
        return Ok(());
    }
    let words = match environment.value(&input.name) {
        EnvironmentValueRef::Absent | EnvironmentValueRef::Unknown => Vec::new(),
        EnvironmentValueRef::Present(SessionValue::ExactScalar(text))
        | EnvironmentValueRef::Present(SessionValue::RuntimeProduced { value: text, .. }) => {
            let words = crate::dispatch_string::gnu_wordsplit(text).ok_or_else(|| {
                format!(
                    "{} option syntax is unresolved or exceeds its budget",
                    input.name
                )
            })?;
            if text.contains("$(") || text.contains('`') {
                return Err("native environment command substitution is unsupported".into());
            }
            words
        }
        _ => return Err(format!("{} option bytes are unresolved", input.name)),
    };

    let explicit = &projection.invocation.args;
    let first = explicit.first().map(argument_structure);
    if words.is_empty()
        && first.as_ref().is_none_or(|word| {
            word.fields == ArgumentFieldCount::ExactlyOne && word.static_prefix.starts_with('-')
        })
    {
        return Ok(());
    }
    if !words.is_empty() {
        let mut environment_invocation = projection.invocation.clone();
        environment_invocation.args = words
            .iter()
            .map(|text| native_arg(text, &command.span))
            .collect();
        let ownership = crate::root_option_ownership(profile, &environment_invocation)
            .ok_or("environment option grammar is not declared")?;
        if ownership.ownership_unresolved
            || ownership.error.is_some()
            || ownership.terminator.is_some()
            || ownership
                .positionals
                .as_ref()
                .is_some_and(|positions| !positions.is_empty())
            || !ownership.additional_positionals.is_empty()
        {
            return Err(format!(
                "{} has incomplete option ownership or non-option arguments",
                input.name
            ));
        }
        if explicit
            .iter()
            .any(|arg| argument_structure(arg).exact_value().is_none())
        {
            return Err("environment options require complete explicit argv".into());
        }
    }

    // Old-style letters own the following argv words before those words can
    // take part in the regular option scan, even without TAR_OPTIONS.
    let first = first
        .as_ref()
        .map(|word| word.exact_value().ok_or("tar option style is unresolved"))
        .transpose()?;
    let fields = modern_tar_fields(first, explicit.len())
        .ok_or_else(|| "old-style option ownership is unresolved".to_string())?;
    if words.len() + fields.len() > 4096
        || words
            .iter()
            .map(String::len)
            .chain(explicit.iter().map(|arg| arg.text.len()))
            .sum::<usize>()
            > 65_536
    {
        return Err("effective option argv exceeds its budget".into());
    }
    let mut args: Vec<_> = words
        .iter()
        .map(|text| native_arg(text, &command.span))
        .collect();
    let mut resolutions: Vec<_> = words
        .into_iter()
        .map(|_| ValueMaterialization::Static)
        .collect();
    for (index, replacement) in fields {
        if let Some(flag) = replacement {
            args.push(native_arg(&flag, &projection.invocation.args[index].span));
            resolutions.push(ValueMaterialization::Static);
        } else {
            args.push(projection.invocation.args[index].clone());
            resolutions.push(projection.arg_resolutions[index].clone());
        }
    }
    projection.invocation.args = args;
    projection.arg_resolutions = resolutions;
    Ok(())
}

fn prepend_javac_options(
    input: &crate::OptionEnvironment,
    command: &caushell_parse::CommandFact,
    environment: &ExecutionEnvironment<'_>,
    projection: &mut MaterializedProjectedInvocation,
) -> Result<(), String> {
    let Some(mut options) = environment
        .scalar(&input.name)
        .map_err(|_| format!("{} option bytes are unresolved", input.name))?
    else {
        return Ok(());
    };
    let is_separator = |ch| matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0c');
    let mut args = Vec::new();
    let mut word = String::new();
    options = options.trim_start_matches(is_separator);
    while !options.is_empty() {
        let ch = options.chars().next().expect("nonempty options");
        options = &options[ch.len_utf8()..];
        if matches!(ch, '\'' | '"') {
            let (part, rest) = options.split_once(ch).ok_or("unclosed javac option quote")?;
            word.push_str(part);
            options = rest;
        } else {
            word.push(ch);
        }
        if options.is_empty() || options.starts_with(is_separator) {
            args.push(native_arg(&word, &command.span));
            word.clear();
            options = options.trim_start_matches(is_separator);
        }
    }
    projection
        .arg_resolutions
        .splice(0..0, vec![ValueMaterialization::Static; args.len()]);
    projection.invocation.args.splice(0..0, args);
    Ok(())
}

fn native_arg(text: &str, span: &caushell_parse::SourceSpan) -> ProjectedArg {
    ProjectedArg {
        word_context: Default::default(),
        text: text.to_owned(),
        implicit_input_source: None,
        runtime_argument_domain: None,
        runtime_data: true,
        substitution_shape: None,
        native_region_field: None,
        lexical_field_prefix: None,
        kind: if text == "--" {
            ProjectedArgKind::DashDash
        } else if text.starts_with('-') {
            ProjectedArgKind::Flag
        } else {
            ProjectedArgKind::Positional
        },
        quoted: true,
        node_kind: "environment_option_argv".into(),
        span: span.clone(),
    }
}

/// Old option letters own their following operands before environment options
/// are prepended. Other old grammars remain unproved, never positional data.
pub(crate) fn modern_tar_argv(argv: &[String]) -> Option<Vec<String>> {
    Some(
        modern_tar_fields(argv.first().map(String::as_str), argv.len())?
            .into_iter()
            .map(|(index, replacement)| replacement.unwrap_or_else(|| argv[index].clone()))
            .collect(),
    )
}

fn modern_tar_fields(first: Option<&str>, argc: usize) -> Option<Vec<(usize, Option<String>)>> {
    let Some(first) = first else {
        return Some(Vec::new());
    };
    if first.starts_with('-') {
        return Some((0..argc).map(|index| (index, None)).collect());
    }
    if first.is_empty() || !first.bytes().all(|c| b"cxtrudAvphOPzjJSfC".contains(&c)) {
        return None;
    }
    let mut result = Vec::new();
    let mut operand = 1;
    for letter in first.chars() {
        result.push((0, Some(format!("-{letter}"))));
        if matches!(letter, 'f' | 'C') {
            if operand >= argc {
                return None;
            }
            result.push((operand, None));
            operand += 1;
        }
    }
    result.extend((operand..argc).map(|index| (index, None)));
    Some(result)
}
