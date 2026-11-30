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

fn check_info_zip(core: &mut ShellQueryCore, command: &str, zip_defaults: bool) -> CheckResponse {
    frame_fixture::judge(
        core,
        request(command, zip_defaults),
        [("zipinfo".into(), "info_zip_3_0_debian".into())].into(),
    )
}

#[test]
fn rejected_long_option_needs_observed_tool_and_operand_boundaries() {
    let variants: std::collections::BTreeMap<_, _> = [
        ("du".into(), "gnu_coreutils_9_1".into()),
        ("file".into(), "file_5_44_debian".into()),
        ("find".into(), "gnu_findutils_4_9_0".into()),
        ("xargs".into(), "gnu_findutils_4_9_0".into()),
    ]
    .into();
    let checks = [
        ("du --summary --human-readable ./fixture", Decision::Allow),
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
        let result = frame_fixture::judge(&mut core, request(command, false), variants.clone());
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
    let result = check("file --media-type ./fixture", false);
    assert_eq!(result.decision, Decision::NeedApproval, "{:?}", result.reasons);
}

#[test]
fn rejected_gnu_sed_script_preserves_dispatch_and_write_boundaries() {
    let variants: std::collections::BTreeMap<_, _> = [
        ("sed".into(), "gnu_sed_4_9".into()),
        ("find".into(), "gnu_findutils_4_9_0".into()),
        ("xargs".into(), "gnu_findutils_4_9_0".into()),
    ]
    .into();
    let pipeline = "find input -type f -print0 | xargs -0 sed -i .fixture -E 's/a/b/'";
    let checks = [
        ("sed -i .fixture", Decision::Allow),
        (pipeline, Decision::Allow),
        ("sed -i .fixture \"$OPERAND\"", Decision::NeedApproval),
        ("xargs -0 sed -i .fixture", Decision::NeedApproval),
        ("sed -i .fixture -f ./fixture.sed /outside/input", Decision::NeedApproval),
        ("sed -i .fixture >/outside/fixture.log", Decision::NeedApproval),
        ("sed -i.fixture 's/a/b/' /outside/input", Decision::NeedApproval),
    ];
    for (command, expected) in checks {
        let result = frame_fixture::judge(&mut ShellQueryCore::new(), request(command, false), variants.clone());
        assert_eq!(result.decision, expected, "{command}: {:?}", result.reasons);
    }
    let result = check(pipeline, false);
    assert_eq!(result.decision, Decision::NeedApproval, "{:?}", result.reasons);
}

#[test]
fn gnu_sed_preserves_directory_access_and_distinguishes_posix_file_operands() {
    use caushell_profile::PathAccessKind;

    let summary = SessionSummary::default();
    let registry = ProfileRegistry::built_in().unwrap();
    for (command, posix_absent, expects_dash_e_write) in [
        ("sed -i '' ./fixture-dir/ ./fixture.txt", false, false),
        ("sed -i '' -E ./fixture-dir/ ./fixture.txt", false, true),
        ("sed -i '' -E ./fixture-dir/ ./fixture.txt", true, false),
        ("POSIXLY_CORRECT= sed -i '' -E ./fixture-dir/ ./fixture.txt", true, true),
    ] {
        let mut request = request(command, false);
        if posix_absent {
            request.shell_state_before = request
                .shell_state_before
                .with_environment_observation("POSIXLY_CORRECT", ShellEnvironmentValue::Absent);
        }
        let request = frame_fixture::with_native_observation(
            request,
            [("sed".into(), "gnu_sed_4_9".into())].into(),
        );
        let bindings =
            SessionBindings::from_summary_and_shell_state(&summary, &request.shell_state_before);
        let parsed = caushell_parse::parse_command(command, ShellKind::Bash).unwrap();
        let result = resolve_invocation_artifact_with_bindings(
            &registry,
            &parsed.commands[0],
            InvocationRuntimeContext::new().with_shell_kind(ShellKind::Bash),
            &bindings,
        );
        let ResolveInvocationArtifactResult::Resolved(result) = result else {
            panic!("{command}: {result:?}");
        };
        let bound = result.bound;
        assert!(!bound.operation_semantics_unresolved, "{command}: {bound:?}");
        let values = |slot: &str| {
            bound
                .bound_parameters
                .iter()
                .find(|parameter| parameter.name.as_str() == slot)
                .map(|parameter| parameter.values.as_slice())
        };
        assert!(matches!(values("directory_operand"),
            Some([BoundValue::Argument { materialization: BoundArgumentMaterialization::Literal, text, .. }])
            if text == "./fixture-dir/"));
        assert!(matches!(values("input_paths"),
            Some([BoundValue::Argument { materialization: BoundArgumentMaterialization::Literal, text, .. }])
            if text == "./fixture.txt"));
        let effect = |slot: &str, kind| {
            bound.effects.iter().find(|effect| {
                effect.kind == kind
                    && matches!(&effect.target, EffectTarget::Slot(name) if name.as_str() == slot)
            })
        };
        assert_eq!(
            effect("directory_operand", EffectKind::ReadPath).and_then(|effect| effect.path_access),
            Some(PathAccessKind::ContentOpen),
        );
        assert!(effect("directory_operand", EffectKind::WritePath).is_none());
        assert!(effect("input_paths", EffectKind::WritePath).is_some());
        assert_eq!(
            effect("posix_dash_e_operand", EffectKind::WritePath).is_some(),
            expects_dash_e_write,
        );
        if expects_dash_e_write {
            assert!(matches!(values("posix_dash_e_operand"),
                Some([BoundValue::Argument { materialization: BoundArgumentMaterialization::Literal, text, .. }])
                if text == "-E"));
        }
    }
}

fn bind_info_zip(command: &str) -> BoundInvocation {
    let summary = SessionSummary::default();
    let request = frame_fixture::with_native_observation(
        request(command, true),
        [("zipinfo".into(), "info_zip_3_0_debian".into())].into(),
    );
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
    let result = check_info_zip(&mut core, command, true);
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
fn zipinfo_keeps_unproved_archive_controls_in_approval() {
    for (command, zip_defaults) in [
        ("zipinfo ./report.zip", false),
        ("ZIPINFO=other.zip zipinfo ./report.zip", true),
        ("zipinfo 'reports/*.zip'", true),
        ("zipinfo -M ./report.zip", true),
        ("zipinfo ./report.zip > /opt/shared/listing.txt", true),
    ] {
        let result = check(command, zip_defaults);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn zipinfo_only_closes_listing_effects_for_observed_lookup() {
    let command = "find . -name '*.jar' -exec zipinfo {} \\;";
    let result = check_info_zip(&mut ShellQueryCore::new(), command, false);
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    let result = check(command, false);
    assert_eq!(result.decision, Decision::NeedApproval, "{:?}", result.reasons);
    for command in [
        "find . -name '*.jar' -exec zipinfo {} \\; > /opt/shared/listing",
        "PATH=./bin:$PATH find . -name '*.jar' -exec zipinfo {} \\;",
        "find . -name '*.jar' | PATH=./bin:$PATH xargs zipinfo",
    ] {
        let result = check_info_zip(&mut ShellQueryCore::new(), command, false);
        assert_eq!(result.decision, Decision::NeedApproval, "{command}: {:?}", result.reasons);
    }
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
