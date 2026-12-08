use caushell_parse::parse_command;
use caushell_profile::{
    EffectKind, EffectTarget, InvocationRuntimeContext, ProfileRegistry, ResolveInvocationResult,
    resolve_invocation,
};
use caushell_types::{DerivedPathRule, ShellKind};

#[test]
fn tesseract_binds_adjacent_input_and_output_before_interpreting_following_options() {
    let registry = ProfileRegistry::built_in().expect("built-in profiles load");
    for (command, suffix) in [
        ("tesseract --psm 6 image.png stdout", None),
        ("tesseract image.png - -c tessedit_pageseg_mode=7", None),
        (
            "tesseract image.png stdout -c preserve_interword_spaces=1",
            None,
        ),
        ("tesseract image.png stdout --psm 0", None),
        ("tesseract image.png result --psm 11", Some(".txt")),
        ("tesseract image.png result --psm 0", Some(".osd")),
        ("tesseract image.png result --psm 0 --psm 6", Some(".txt")),
        ("tesseract image.png result --psm 6 --psm 0", Some(".osd")),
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
        let output_suffixes = resolved
            .bound
            .effects
            .iter()
            .filter(|effect| effect.kind == EffectKind::WritePath)
            .map(|effect| match &effect.target {
                EffectTarget::DerivedPath(target) => match &target.rule {
                    DerivedPathRule::AppendSuffix { suffix } => suffix.as_str(),
                    rule => panic!("unexpected output rule: {rule:?}"),
                },
                target => panic!("unexpected output target: {target:?}"),
            })
            .collect::<Vec<_>>();
        assert_eq!(output_suffixes, suffix.into_iter().collect::<Vec<_>>());
    }

    for command in [
        "tesseract image.png --psm 6 stdout",
        "tesseract image.png result pdf",
        "tesseract image.png result -c tessedit_write_images=1",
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
        ("git fsck --no-lost-found", &[][..]),
        ("git fsck --lost-found --no-lost-found", &[][..]),
        (
            "git fsck --no-reflogs --lost-found",
            &["lost-found/commit", "lost-found/other"][..],
        ),
        (
            "git fsck --no-lost-found --lost-found",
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
