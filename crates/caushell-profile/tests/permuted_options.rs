//! Synthetic names verify argument ownership without command-specific logic.
use caushell_parse::parse_command;
use caushell_profile::*;
use caushell_types::ShellKind;

fn profile(policy: OptionScopePolicy) -> CommandProfile {
    let mut p = CommandProfile::new("synthetic-transfer").with_option_scope(policy);
    for (id, flag) in [("format", "-f"), ("output", "-o"), ("name", "--name")] {
        p = p.with_modifier(
            Modifier::new(id).with_flag_name(flag).with_parameter(
                Parameter::new(
                    id,
                    SemanticType::PlainValue,
                    BindingSpec::FollowingMatchedFlag {
                        operand_mode: FlagOperandMode::NextArg,
                    },
                )
                .variadic(),
            ),
        );
    }
    p.with_modifier(Modifier::new("quiet").with_flag_name("-q"))
        .with_modifier(Modifier::new("help").with_flag_name("--help"))
        .with_form(
            Form::new("transfer")
                .with_selector(SelectorExpr::Not(Box::new(SelectorExpr::Predicate(
                    SelectorPredicate::HasModifier(ModifierId::new("help")),
                ))))
                .with_parameter(
                    Parameter::new(
                        "files",
                        SemanticType::PlainValue,
                        BindingSpec::RemainingPositionals,
                    )
                    .optional()
                    .variadic(),
                ),
        )
        .with_form(
            Form::new("show_help")
                .with_selector_predicate(SelectorPredicate::HasModifier(ModifierId::new("help"))),
        )
}

fn bind(policy: OptionScopePolicy, command: &str) -> BoundInvocation {
    let p = profile(policy);
    let parsed = parse_command(command, ShellKind::Bash).unwrap();
    let projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
    let selection = select_invocation(&p, &projection).unwrap_or_else(|e| panic!("{command}: {e}"));
    let b = bind_invocation(&p, &projection, &selection);
    assert!(b.residuals.is_empty(), "{command}: {b:?}");
    b
}
fn values<'a>(b: &'a BoundInvocation, name: &str) -> Vec<&'a str> {
    b.bound_parameters
        .iter()
        .filter(|p| p.name.as_str() == name)
        .flat_map(|p| &p.values)
        .map(|v| match v {
            BoundValue::Argument { text, .. } => text.as_str(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn selection_for(policy: OptionScopePolicy, command: &str) -> BoundInvocation {
    let p = profile(policy);
    let parsed = parse_command(command, ShellKind::Bash).unwrap();
    let projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
    let selection = select_invocation(&p, &projection).unwrap();
    bind_invocation(&p, &projection, &selection)
}

fn unresolved(b: &BoundInvocation) -> bool {
    b.residuals
        .iter()
        .any(|r| r.kind == ResidualKind::UnboundControlSurface)
}

#[test]
fn unknown_words_before_native_option_boundary_are_not_proven_file_operands() {
    for c in [
        "synthetic-transfer file $DATA",
        "synthetic-transfer file \"$DATA\"",
        "synthetic-transfer -f value \"$DATA\"",
    ] {
        let b = selection_for(OptionScopePolicy::PermutedOptions, c);
        assert!(unresolved(&b), "{c}: {b:?}");
    }
    for c in [
        "synthetic-transfer -- \"$DATA\"",
        "synthetic-transfer file -- $DATA",
        "synthetic-transfer ./\"$DATA\"",
        "synthetic-transfer -f \"$DATA\" file",
    ] {
        let b = selection_for(OptionScopePolicy::PermutedOptions, c);
        assert!(!unresolved(&b), "{c}: {b:?}");
    }
}

#[test]
fn glob_attached_to_a_plain_option_does_not_consume_another_word() {
    let mut p = profile(OptionScopePolicy::PermutedOptions);
    p.modifiers[2].parameters[0].binding = BindingSpec::FollowingMatchedFlag {
        operand_mode: FlagOperandMode::EqualsOrNextArg,
    };
    let resolve = |p: &CommandProfile, command: &str| {
        let parsed = parse_command(command, ShellKind::Bash).unwrap();
        let projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
        let selection = select_invocation(p, &projection).unwrap();
        bind_invocation(p, &projection, &selection)
    };
    let command = "synthetic-transfer in --name=group/* -o out";
    let bound = resolve(&p, command);
    assert!(!unresolved(&bound));
    assert_eq!(values(&bound, "output"), ["out"]);
    assert_eq!(values(&bound, "files"), ["in"]);
    for other in [
        "synthetic-transfer in --name group/* -o out",
        "synthetic-transfer in --name=$data -o out",
        "synthetic-transfer in --name=*$data -o out",
    ] {
        assert!(unresolved(&resolve(&p, other)), "{other}");
    }

    // Removing the entire word would now change the selected operation.
    p.forms[0].selector = SelectorExpr::Predicate(SelectorPredicate::HasModifier(
        ModifierId::new("name"),
    ));
    assert!(unresolved(&resolve(&p, command)));
}

#[test]
fn disappearing_or_multiword_option_operands_keep_known_semantics_but_not_ownership() {
    for policy in [
        OptionScopePolicy::LeadingOptions,
        OptionScopePolicy::PermutedOptions,
    ] {
        let b = selection_for(policy, "synthetic-transfer -f $DATA -o out file");
        assert!(unresolved(&b), "{policy:?}: {b:?}");
        assert_eq!(values(&b, "output"), ["out"]);
        let b = selection_for(policy, "synthetic-transfer -f \"$DATA\" -o out file");
        assert!(!unresolved(&b), "{policy:?}: {b:?}");
    }
}

#[test]
fn bounded_native_batches_keep_per_item_path_proof_without_claiming_scalar_arity() {
    let p = profile(OptionScopePolicy::PermutedOptions);
    let parsed = parse_command("synthetic-transfer file placeholder", ShellKind::Bash).unwrap();
    let mut projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
    let tail = &mut projection.args[1];
    tail.text.clear();
    tail.implicit_input_source = Some(caushell_types::ImplicitInputSource::StdinData);
    tail.node_kind = "runtime_argument_list".into();
    tail.runtime_argument_domain = Some(caushell_types::RuntimeArgumentDomain::PathSet {
        roots: vec!["./input".into()],
        may_escape: false,
        basename_suffix: None,
        no_adjacent_slashes: false,
        dot_relative_components: false,
        execdir_leaf: false,
    });
    let shape = argument_structure(tail);
    assert_eq!(shape.fields, ArgumentFieldCount::ZeroOrMore);
    assert!(!shape.may_start_with("-"));
    let selected = select_invocation(&p, &projection).unwrap();
    assert!(!unresolved(&bind_invocation(&p, &projection, &selected)));
    projection.args[1].node_kind = "runtime_scalar".into();
    projection.args[1].runtime_argument_domain =
        Some(caushell_types::RuntimeArgumentDomain::PathTemplate {
            roots: vec!["./input".into()],
            may_escape: false,
            prefix: "".into(),
            suffix: ".bak".into(),
        });
    let shape = argument_structure(&projection.args[1]);
    assert_eq!(shape.fields, ArgumentFieldCount::ExactlyOne);
    assert!(!shape.may_start_with("-"));
    let selected = select_invocation(&p, &projection).unwrap();
    assert!(!unresolved(&bind_invocation(&p, &projection, &selected)));
    projection.args[1].runtime_argument_domain =
        Some(caushell_types::RuntimeArgumentDomain::Unbounded);
    let selected = select_invocation(&p, &projection).unwrap();
    assert!(unresolved(&bind_invocation(&p, &projection, &selected)));
}

#[test]
fn options_after_files_preserve_operand_order_without_rewriting_argv() {
    for c in [
        "synthetic-transfer -q -o out one two",
        "synthetic-transfer one -q -o out two",
        "synthetic-transfer one two -q -o out",
    ] {
        let b = bind(OptionScopePolicy::PermutedOptions, c);
        assert_eq!(values(&b, "files"), ["one", "two"]);
        assert_eq!(values(&b, "output"), ["out"]);
    }
}

#[test]
fn native_text_templates_prove_ownership_without_fabricating_values() {
    use caushell_types::{ImplicitInputSource, RuntimeArgumentDomain};
    let p = profile(OptionScopePolicy::PermutedOptions);
    for (template, control) in [
        ("data:{}", false),
        ("{}", true),
        ("{} END", true),
        ("-{}", true),
    ] {
        let parsed = parse_command("synthetic-transfer placeholder", ShellKind::Bash).unwrap();
        let mut projection =
            project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
        let arg = &mut projection.args[0];
        arg.text.clear();
        arg.implicit_input_source = Some(ImplicitInputSource::StdinData);
        arg.node_kind = "runtime_scalar".into();
        arg.runtime_argument_domain =
            Some(RuntimeArgumentDomain::Unbounded.substitute_into(template, "{}"));
        let selected = select_invocation(&p, &projection).unwrap();
        let b = bind_invocation(&p, &projection, &selected);
        assert_eq!(unresolved(&b), control, "{template}: {b:?}");
        assert!(
            b.bound_parameters
                .iter()
                .flat_map(|p| &p.values)
                .any(|v| matches!(v, BoundValue::ImplicitInput { .. })),
            "{template}: {b:?}"
        );
    }
    // A required option owns its following single field, even when the field
    // begins with a dash. It remains runtime input, not another option.
    let parsed = parse_command("synthetic-transfer -f placeholder", ShellKind::Bash).unwrap();
    let mut projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
    let arg = &mut projection.args[1];
    arg.text.clear();
    arg.implicit_input_source = Some(ImplicitInputSource::StdinData);
    arg.node_kind = "runtime_scalar".into();
    arg.runtime_argument_domain =
        Some(RuntimeArgumentDomain::Unbounded.substitute_into("--{}", "{}"));
    let selected = select_invocation(&p, &projection).unwrap();
    let b = bind_invocation(&p, &projection, &selected);
    assert!(!unresolved(&b), "{b:?}");
    assert!(
        b.bound_parameters
            .iter()
            .filter(|p| p.name.as_str() == "format")
            .flat_map(|p| &p.values)
            .any(|v| matches!(v, BoundValue::ImplicitInput { .. }))
    );
}
#[test]
fn flag_shaped_option_values_are_never_modifiers() {
    for value in ["--help", "-o", "--", "-q"] {
        let c = format!("synthetic-transfer one -f {value} -o out two");
        let b = bind(OptionScopePolicy::PermutedOptions, &c);
        assert_eq!(b.form_id.as_str(), "transfer");
        assert_eq!(values(&b, "format"), [value]);
        assert_eq!(values(&b, "output"), ["out"]);
        assert_eq!(values(&b, "files"), ["one", "two"]);
        assert!(!b.applied_modifiers.iter().any(|id| id.as_str() == "help"));
    }
}
#[test]
fn real_separator_owns_the_entire_remaining_tail() {
    let b = bind(
        OptionScopePolicy::PermutedOptions,
        "synthetic-transfer one -f -- -- two --help -o out",
    );
    assert_eq!(values(&b, "format"), ["--"]);
    assert_eq!(values(&b, "files"), ["one", "two", "--help", "-o", "out"]);
    assert!(values(&b, "output").is_empty());
}
#[test]
fn inline_attached_and_clustered_values_are_owned_once() {
    let b = bind(
        OptionScopePolicy::PermutedOptions,
        "synthetic-transfer one -qf--help --name=--help -oout two",
    );
    assert_eq!(values(&b, "format"), ["--help"]);
    assert_eq!(values(&b, "name"), ["--help"]);
    assert_eq!(values(&b, "output"), ["out"]);
    assert_eq!(values(&b, "files"), ["one", "two"]);
}
#[test]
fn unknown_arity_or_missing_operands_cannot_certify_a_form() {
    let p = profile(OptionScopePolicy::PermutedOptions);
    for c in [
        "synthetic-transfer one --unknown --help",
        "synthetic-transfer one -o",
        "synthetic-transfer one -qx data",
        "synthetic-transfer --help=value",
    ] {
        let parsed = parse_command(c, ShellKind::Bash).unwrap();
        let projection = project_invocation(&parsed.commands[0], InvocationRuntimeContext::new());
        assert!(select_invocation(&p, &projection).is_err(), "{c}");
    }
}
#[test]
fn actual_information_option_still_selects_early_exit() {
    let b = bind(
        OptionScopePolicy::PermutedOptions,
        "synthetic-transfer one -o out --help",
    );
    assert_eq!(b.form_id.as_str(), "show_help");
}

#[test]
fn declared_attached_operand_can_repeat_its_own_option_letter() {
    for (c, output) in [
        ("synthetic-transfer -oout file", "out"),
        ("synthetic-transfer file -qooo", "oo"),
    ] {
        let b = bind(OptionScopePolicy::PermutedOptions, c);
        assert_eq!(values(&b, "output"), [output]);
        assert_eq!(values(&b, "files"), ["file"]);
    }
}

#[test]
fn stdout_declaration_defaults_off_when_omitted_from_yaml() {
    let source = include_str!("../profiles/env.yaml");
    let p =
        load_command_profile_from_str(&source.replace("          stdout_to_parent: true\n", ""))
            .unwrap();
    let targets: Vec<_> = p
        .forms
        .iter()
        .flat_map(|f| &f.effects)
        .filter_map(|e| match &e.target {
            EffectTarget::Dispatch(target) => Some(target),
            _ => None,
        })
        .collect();
    assert!(!targets.is_empty());
    assert!(targets.iter().all(|t| !t.stdout_to_parent));
    let malformed = source.replace("stdout_to_parent: true", "stdout_to_parent: invalid");
    assert!(load_command_profile_from_str(&malformed).is_err());
}
#[test]
fn leading_scope_keeps_child_option_text_as_data() {
    let b = bind(
        OptionScopePolicy::LeadingOptions,
        "synthetic-transfer one --help -o out",
    );
    assert_eq!(b.form_id.as_str(), "transfer");
    assert_eq!(values(&b, "files"), ["one", "--help", "-o", "out"]);
}
#[test]
fn legacy_all_arguments_is_unchanged_until_profile_opts_in() {
    assert_eq!(
        profile(OptionScopePolicy::default()).option_scope,
        OptionScopePolicy::AllArguments
    );
    let b = bind(
        OptionScopePolicy::AllArguments,
        "synthetic-transfer -f --help",
    );
    assert_eq!(b.form_id.as_str(), "show_help");
}

#[test]
fn temporal_attachments_own_only_proven_scalar_suffixes() {
    let registry = ProfileRegistry::built_in().unwrap();
    for (command, expected_gap) in [
        (r#"date --date="@$TIME""#, false),
        (r#"date -d@"$TIME""#, false),
        (r#"touch --date="$(date)" target.txt"#, false),
        (r#"touch -d@"$TIME" target.txt"#, false),
        (r#"touch -d"$TIME" target.txt"#, false),
        (r#"touch -t"$TIME" target.txt"#, false),
        (r#"touch -d"$TIME" target.txt other.txt"#, true),
        (r#"touch -d"$TIME" -- target.txt"#, true),
        (r#"touch -d"$TIME" "$FILE""#, true),
        (r#"date -d"$TIME" target.txt"#, true),
        (r#"touch --date=$TIME target.txt"#, true),
        (r#"touch --date="$@" target.txt"#, true),
        (r#"touch --reference="$FILE" target.txt"#, true),
    ] {
        let parsed = parse_command(command, ShellKind::Bash).unwrap();
        let record = resolve_invocation_artifact_with_bindings(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new(),
            &SessionBindings::new(),
        );
        match record {
            ResolveInvocationArtifactResult::Resolved(resolved) => assert_eq!(
                unresolved(&resolved.bound),
                expected_gap,
                "{command}: {:?}",
                resolved.bound.residuals
            ),
            ResolveInvocationArtifactResult::SelectionError { .. } if expected_gap => {}
            other => panic!("{command}: {other:#?}"),
        }
    }
}
