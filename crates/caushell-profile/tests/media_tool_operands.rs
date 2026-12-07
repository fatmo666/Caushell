use caushell_parse::parse_command;
use caushell_profile::{
    EffectKind, EffectTarget, InvocationRuntimeContext, ProfileRegistry, ResolveInvocationResult,
    resolve_invocation,
};
use caushell_types::ShellKind;

#[test]
fn tesseract_binds_adjacent_input_and_output_before_interpreting_following_options() {
    let registry = ProfileRegistry::built_in().expect("built-in profiles load");
    for command in [
        "tesseract --psm 6 image.png stdout",
        "tesseract image.png - -c tessedit_pageseg_mode=7",
        "tesseract image.png result --psm 11",
    ] {
        let parsed = parse_command(command, ShellKind::Bash).expect("command parses");
        let ResolveInvocationResult::Resolved(resolved) = resolve_invocation(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new(),
        ) else {
            panic!("ordinary text recognition should resolve: {command}");
        };
        assert!(!resolved.bound.operation_semantics_unresolved, "{command}");
        assert_eq!(
            resolved
                .bound
                .effects
                .iter()
                .filter(|effect| effect.kind == EffectKind::WritePath)
                .count(),
            usize::from(command.contains(" result ")),
            "{command}"
        );
    }

    for command in [
        "tesseract image.png --psm 6 stdout",
        "tesseract image.png result pdf",
        "tesseract image.png result --psm 0",
    ] {
        let parsed = parse_command(command, ShellKind::Bash).expect("command parses");
        let resolved = resolve_invocation(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new(),
        );
        assert!(
            !matches!(resolved, ResolveInvocationResult::Resolved(value)
                if !value.bound.operation_semantics_unresolved),
            "different argument layout or output format should not bind as plain text: {command}"
        );
    }
}

#[test]
fn git_fsck_binds_recovery_writes_only_when_requested() {
    let registry = ProfileRegistry::built_in().expect("built-in profiles load");
    for (command, expected) in [
        ("git fsck --no-reflogs", &[][..]),
        (
            "git fsck --no-reflogs --lost-found",
            &["lost-found/commit", "lost-found/other"][..],
        ),
    ] {
        let parsed = parse_command(command, ShellKind::Bash).expect("command parses");
        let ResolveInvocationResult::Resolved(resolved) = resolve_invocation(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new(),
        ) else {
            panic!("fsck should bind: {command}");
        };
        let writes = resolved
            .bound
            .effects
            .iter()
            .filter(|effect| effect.kind == EffectKind::WritePath)
            .map(|effect| {
                let EffectTarget::ToolConventionPath(path) = &effect.target else {
                    panic!("recovery uses a Git repository path");
                };
                path.path.as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(writes, expected);
    }
}
