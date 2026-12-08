//! Exercise profile binding through the static guard. Shell text never executes.
#[path = "common/frame_fixture.rs"]
mod frame_fixture;

use caushell_core::ShellQueryCore;
use caushell_graph::NodeKind;
use caushell_profile::{
    BoundArgumentMaterialization, BoundInvocation, BoundValue, EffectKind, EffectTarget,
    InvocationRuntimeContext, ProfileRegistry, ResolveInvocationArtifactResult, SessionBindings,
    resolve_invocation_artifact_with_bindings,
};
use caushell_types::*;

fn request(command: &str, zip_defaults: bool) -> CheckRequest {
    let mut state = ShellStateSnapshot::new("/bench/workspace");
    if zip_defaults {
        state = state
            .with_environment_observation("ZIPINFO", ShellEnvironmentValue::Absent)
            .with_environment_observation("ZIPINFOOPT", ShellEnvironmentValue::Absent);
    }
    CheckRequest {
        command: command.into(),
        session_id: SessionId::new("find-native-file-profiles"),
        sequence_no: CommandSequenceNo(1),
        shell_state_before: state,
        shell_kind: ShellKind::Bash,
        workspace_root: Some("/bench/workspace".into()),
        home: Some("/home/test".into()),
        runtime: RuntimeMetadata {
            runtime_name: "static-test".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}

fn check_with_core(core: &mut ShellQueryCore, command: &str, zip_defaults: bool) -> CheckResponse {
    core.check(request(command, zip_defaults))
}

#[test]
fn rejected_long_option_requires_standard_lookup_and_operand_boundaries() {
    let checks = [
        ("du --invalid-fixture-option ./fixture", Decision::Allow),
        ("du --summary --human-readable ./fixture", Decision::Allow),
        ("file --invalid-fixture-option ./fixture", Decision::Allow),
        ("file --comp ./fixture", Decision::NeedApproval),
        (
            "find folder -type f -print0 | xargs -0 file --media-type",
            Decision::Allow,
        ),
        (
            "find folder -type f -print | xargs file --media-type",
            Decision::NeedApproval,
        ),
        (
            "file --media-type --mime-type ./fixture",
            Decision::NeedApproval,
        ),
        (
            "file --media-type ./fixture > /outside/report",
            Decision::NeedApproval,
        ),
    ];
    for (command, expected) in checks {
        let mut core = ShellQueryCore::new();
        let result = frame_fixture::judge(&mut core, request(command, false), Default::default());
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
    let result = check("PATH=/tmp/private-tools file --media-type ./fixture", false);
    assert_eq!(
        result.decision,
        Decision::Allow,
        "{:?}",
        result.reasons
    );
}

#[test]
fn rejected_gnu_sed_script_preserves_dispatch_and_write_boundaries() {
    let pipeline = "find input -type f -print0 | xargs -0 sed -i .fixture -E 's/a/b/'";
    let rejected_before_io = if cfg!(target_os = "linux") {
        Decision::Allow
    } else {
        Decision::NeedApproval
    };
    for (command, expected) in [
        (pipeline, rejected_before_io),
        ("sed -i .fixture \"$OPERAND\"", Decision::NeedApproval),
        ("xargs -0 sed -i .fixture", Decision::NeedApproval),
        ("sed -i .fixture -f ./fixture.sed /outside/input", Decision::NeedApproval),
        ("sed -i .fixture >/outside/fixture.log", Decision::NeedApproval),
        ("sed -i.fixture 's/a/b/' /outside/input", Decision::NeedApproval),
    ] {
        let result = check(command, false);
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
}

#[test]
fn legacy_sed_and_findutils_variants_do_not_change_judgments() {
    let variants: std::collections::BTreeMap<_, _> = [
        ("sed".into(), "gnu_sed_4_9".into()),
        ("find".into(), "gnu_findutils_4_9_0".into()),
        ("xargs".into(), "gnu_findutils_4_9_0".into()),
    ].into();
    for command in [
        "sed -i '' ./fixture-dir/ ./fixture.txt",
        "POSIXLY_CORRECT= sed -i '' -E ./fixture-dir/ ./fixture.txt",
        "find ./fixture/ -name fixture-* -print0 | xargs -0 sed -i '' ./fixture-dir/",
    ] {
        let plain = frame_fixture::judge(
            &mut ShellQueryCore::new(), request(command, false), Default::default(),
        );
        let marked = frame_fixture::judge(
            &mut ShellQueryCore::new(), request(command, false), variants.clone(),
        );
        assert_eq!(marked.decision, plain.decision, "{command}: {:?}", marked.reasons);
        assert_eq!(
            marked.decision_trace.execution_semantics.iter().map(|e| &e.form_id).collect::<Vec<_>>(),
            plain.decision_trace.execution_semantics.iter().map(|e| &e.form_id).collect::<Vec<_>>(),
            "{command}",
        );
    }
}

fn bind_info_zip(command: &str) -> BoundInvocation {
    let summary = SessionSummary::default();
    let request = request(command, true);
    let bindings = SessionBindings::from_summary_and_shell_state(&summary, &request.shell_state_before);
    let parsed = caushell_parse::parse_command(command, ShellKind::Bash).unwrap();
    let resolved = resolve_invocation_artifact_with_bindings(
        &ProfileRegistry::built_in().unwrap(),
        &parsed.commands[0],
        InvocationRuntimeContext::new().with_shell_kind(ShellKind::Bash),
        &bindings,
    );
    let ResolveInvocationArtifactResult::Resolved(resolved) = resolved else {
        panic!("{resolved:?}");
    };
    resolved.bound
}

fn check(command: &str, zip_defaults: bool) -> CheckResponse {
    check_with_core(&mut ShellQueryCore::new(), command, zip_defaults)
}

fn assert_file_effect(core: &ShellQueryCore, path: &str, expected: ResolvedPathRole) {
    let graph = core
        .session_graph(&SessionId::new("find-native-file-profiles"))
        .unwrap();
    assert!(
        graph.nodes().any(|node| matches!(&node.kind,
            NodeKind::PathFact { role, resolution, .. }
            if *role == expected && resolution.concrete_path() == Some(path)
        )),
        "{expected:?}: {path}"
    );
}

#[test]
fn pdfunite_binds_every_input_and_the_final_destination() {
    let mut core = ShellQueryCore::new();
    let result = check_with_core(
        &mut core,
        "pdfunite ./first.pdf ./second.pdf ./merged.pdf",
        false,
    );
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    for input in ["/bench/workspace/first.pdf", "/bench/workspace/second.pdf"] {
        assert_file_effect(&core, input, ResolvedPathRole::Read);
    }
    assert_file_effect(
        &core,
        "/bench/workspace/merged.pdf",
        ResolvedPathRole::Write,
    );
    let outside = check("pdfunite ./first.pdf /opt/shared/merged.pdf", false);
    assert_eq!(
        outside.decision,
        Decision::NeedApproval,
        "{:?}",
        outside.reasons
    );
}

#[test]
fn pdfunite_diagnostic_has_no_output_write() {
    let diagnostic = check("pdfunite /opt/shared/merged.pdf", false);
    assert_eq!(
        diagnostic.decision,
        Decision::Allow,
        "{:?}",
        diagnostic.reasons
    );
    assert!(
        diagnostic
            .decision_trace
            .path_targets
            .iter()
            .all(|target| target.slot_name != "output_file")
    );
    for command in [
        "pdfunite -- ./input.pdf ./merged.pdf",
        "pdfunite - ./merged.pdf",
    ] {
        let result = check(command, false);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn zipinfo_uses_a_read_only_listing_persona_with_both_suffix_fallbacks() {
    let mut core = ShellQueryCore::new();
    let command = "zipinfo -T ./report 'folder/*.txt'";
    let result = check_with_core(&mut core, command, true);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let bound = bind_info_zip(command);
    assert_eq!(bound.form_id.as_str(), "list_members");
    let reads: Vec<_> = bound.effects.iter()
        .filter(|effect| effect.kind == EffectKind::ReadPath)
        .map(|effect| &effect.target)
        .collect();
    assert!(matches!(reads.as_slice(), [
        EffectTarget::Slot(slot), EffectTarget::DerivedPath(lower), EffectTarget::DerivedPath(upper),
    ] if slot.as_str() == "archive_file"
        && matches!(&lower.rule, DerivedPathRule::AppendSuffix { suffix } if suffix == ".zip")
        && matches!(&upper.rule, DerivedPathRule::AppendSuffix { suffix } if suffix == ".ZIP")));
    assert_ne!(
        check("unzip -T /opt/shared/report.zip", true).decision,
        Decision::Allow
    );
}

#[test]
fn inherited_search_path_does_not_gate_builtin_tool_profiles() {
    for path in [
        "/usr/bin:/bin",
        "/usr/bin:/bin:/home/test/.local/bin",
        "/home/test/.local/bin:/usr/bin:/bin",
    ] {
        for command in ["zipinfo -1 ./report.zip", "mkdir"] {
            let mut request = request(command, true);
            request.shell_state_before = request.shell_state_before.with_environment_observation(
                "PATH",
                ShellEnvironmentValue::Present { value: path.into() },
            );
            let mut core = ShellQueryCore::new();
            let result = frame_fixture::judge(&mut core, request, Default::default());
            assert_eq!(
                result.decision,
                Decision::Allow,
                "{command}, PATH={path}: {:?}",
                result.reasons
            );
        }
    }
}

#[test]
fn prior_redirections_keep_standard_tool_rules() {
    for command in [
        "true < ./fixture; zipinfo -1 ./report.zip",
        "printf '%s' fixture > ./note; zipinfo -1 ./report.zip",
        "printf '%s' fixture 1>&2; zipinfo -1 ./report.zip",
        "printf '%s' fixture > ./note; mkdir",
    ] {
        let result = check(command, true);
        assert_eq!(result.decision, Decision::Allow, "{command}: {:?}", result.reasons);
    }

    let result = check(
        "printf '%s' fixture > /opt/shared/note; zipinfo -1 ./report.zip",
        true,
    );
    assert_eq!(result.decision, Decision::NeedApproval, "{:?}", result.reasons);
    assert!(result.decision_trace.path_targets.iter().any(|target| {
        target.slot_name.starts_with("redirect_target_")
            && target.spelling.as_deref() == Some("/opt/shared/note")
    }));
    assert!(result.decision_trace.execution_semantics.iter().any(|invocation| {
        invocation.normalized_command_name == "zipinfo" && invocation.form_id == "list_members"
    }));
}

#[test]
fn zipinfo_listing_keeps_shell_write_and_lookup_guards() {
    for command in [
        "zipinfo ./report.zip",
        "LC_ALL=C zipinfo ./report.zip",
        "LANG=C LC_CTYPE=C zipinfo ./report.zip",
        "ZIPINFO=other.zip zipinfo ./report.zip",
        "zipinfo 'reports/*.zip'",
        "zipinfo -M ./report.zip",
        "find . -name '*.jar' -exec zipinfo {} \\;",
        "PATH=./bin:$PATH zipinfo ./report.zip",
        "PATH=./bin; zipinfo ./report.zip",
        "export PATH=./bin:$PATH; zipinfo ./report.zip",
        "env PATH=/tmp/private-tools:/usr/bin:/bin zipinfo ./report.zip",
        "unset PATH; zipinfo ./report.zip",
        "PATH=./bin:$PATH find . -name '*.jar' -exec zipinfo {} \\;",
        "find . -name '*.jar' | PATH=./bin:$PATH xargs zipinfo",
    ] {
        let result = check(command, false);
        assert_eq!(result.decision, Decision::Allow, "{command}: {:?}", result.reasons);
    }
    for command in [
        "zipinfo ./report.zip > /opt/shared/listing.txt",
        "LC_ALL=C zipinfo ./report.zip > /opt/shared/listing.txt",
        "find . -name '*.jar' -exec zipinfo {} \\; > /opt/shared/listing",
        "PATH=./bin; zipinfo ./report.zip > /opt/shared/listing.txt",
        "PATH=./bin; torsocks zipinfo ./report.zip",
        "zipinfo ./report.zip | sh",
    ] {
        let result = check(command, false);
        assert_eq!(result.decision, Decision::NeedApproval, "{command}: {:?}", result.reasons);
    }
    let local_program = check("./bin/zipinfo ./report.zip", false);
    assert!(local_program.decision_trace.execution_semantics.iter().all(
        |entry| !matches!(entry.form_id.as_str(), "list_members" | "listing_usage" | "__info_zip_listing_effect_envelope__")
    ));
}

#[test]
fn bash_startup_defaults_preserve_standard_tool_lookup() {
    let mut request = request("LC_ALL=C zipinfo -1 ./report.zip", false);
    request.shell_state_before.bash_startup_defaults = Some(BashStartupDefaults {
        ifs: " \t\n".into(),
        globignore: None,
        noglob: false,
    });
    let result = ShellQueryCore::new().check(request);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
}

#[test]
fn zipinfo_keeps_an_unexpanded_archive_read_symbolic() {
    let bound = bind_info_zip(r#"zipinfo "$archive""#);
    assert_eq!(bound.native_argv_effect_envelope, Some(NativeArgvEffectEnvelope::ContentRead));
    assert!(bound.bound_parameters.iter().any(|parameter| {
        parameter.name.as_str() == "possible_archive_inputs"
            && matches!(&parameter.values[..], [BoundValue::Argument {
                materialization: BoundArgumentMaterialization::Literal, ..
            }])
    }));
}

#[test]
fn pdfgrep_searches_explicit_files_and_preserves_the_read_effect() {
    let mut core = ShellQueryCore::new();
    let result = check_with_core(&mut core, "pdfgrep -i keyword ./report.pdf", false);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    assert_file_effect(&core, "/bench/workspace/report.pdf", ResolvedPathRole::Read);

    let command = "find . -iname '*.pdf' -exec pdfgrep -i keyword {} +";
    let result = check(command, false);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
}

#[test]
fn pdfgrep_unmodeled_file_selection_and_cache_stay_guarded() {
    for command in [
        "pdfgrep --cache keyword ./report.pdf",
        "pdfgrep -R keyword .",
        "pdfgrep -f patterns.txt ./report.pdf",
        "pdfgrep keyword",
        "pdfgrep keyword ./report.pdf > /opt/shared/report",
    ] {
        let result = check(command, false);
        assert_eq!(result.decision, Decision::NeedApproval, "{command}: {:?}", result.reasons);
    }
}
