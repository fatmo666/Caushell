//! Static checks of registered Python module effects.
#![cfg(unix)]
use caushell_core::ShellQueryCore;
use caushell_types::*;
use std::{fs, os::unix::fs::symlink, path::PathBuf};

struct Fixture {
    root: PathBuf,
    work: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "module-contract-{}-{:?}-{}",
            std::process::id(),
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("a.py"), "source is not executed").unwrap();
        fs::write(work.join("b.py"), "another source").unwrap();
        fs::write(work.join("input.json"), "{}").unwrap();
        Self { root, work }
    }
    fn request(&self, command: &str, sequence: u64) -> CheckRequest {
        let mut shell = ShellStateSnapshot::new(self.work.to_str().unwrap());
        for name in ["BASH_ENV", "ENV", "PYTHONPYCACHEPREFIX"] {
            shell = shell.with_environment_observation(name, ShellEnvironmentValue::Absent);
        }
        shell.observability.variables = ShellStateKnowledge::Complete;
        shell.observability.aliases = ShellStateKnowledge::Complete;
        shell.observability.functions = ShellStateKnowledge::Complete;
        CheckRequest {
            session_id: SessionId::new("python-modules"),
            sequence_no: CommandSequenceNo(sequence),
            command: command.into(),
            shell_state_before: shell,
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "static-test".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
            },
            home: None,
            workspace_root: Some(self.work.to_str().unwrap().into()),
        }
    }

    fn check(&self, command: &str) -> CheckResponse {
        ShellQueryCore::new().check(self.request(command, 1))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn known_modules_follow_normal_file_policy() {
    let f = Fixture::new();
    for command in [
        "python -m json.tool input.json output.json",
        "python3 -m json.tool input.json",
        "python3 -m py_compile a.py",
    ] {
        let result = f.check(command);
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
    }

    let compiled = f.check("python3 -m py_compile a.py");
    assert!(
        compiled
            .decision_trace
            .evidence
            .iter()
            .any(|e| matches!(&e.kind, EvidenceKind::DirectoryTree(tree) if tree.complete))
    );
    assert!(!f.work.join("__pycache__").exists());
    assert!(!f.work.join("output.json").exists());

    for command in [
        "python -m json.tool input.json /outside/output.json",
        "PYTHONPYCACHEPREFIX=/outside/cache python3 -m py_compile a.py",
    ] {
        let result = f.check(command);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn directory_writes_follow_file_links_and_keep_deletion_approval() {
    let f = Fixture::new();
    let command = "python3 -m py_compile a.py b.py";
    assert_eq!(f.check(command).decision, Decision::Allow);
    fs::create_dir(f.work.join("__pycache__")).unwrap();
    symlink(f.work.join("a.py"), f.work.join("__pycache__/other.pyc")).unwrap();
    assert_eq!(f.check(command).decision, Decision::Allow);
    assert_eq!(
        f.check("python3 -m py_compile a.py; rm a.py").decision,
        Decision::NeedApproval
    );
}

#[test]
fn directory_writes_check_the_resolved_file_alongside_the_output_directory() {
    let f = Fixture::new();
    let dist = f.work.join("dist");
    fs::create_dir_all(dist.join("docs")).unwrap();
    symlink("a.py", f.work.join("ref")).unwrap();
    symlink("../../ref", dist.join("docs/guide")).unwrap();
    for command in [
        "python3 -m build --wheel",
        "python -m build -o dist",
        "python3 -m build --outdir=dist",
    ] {
        let r = f.check(command);
        assert_eq!(r.decision, Decision::Allow, "{command}: {:?}", r.reasons);
        assert!(r.decision_trace.path_targets.iter().any(|fact| {
            fact.operation == PathTargetOperation::Write
                && matches!(&fact.resolution, SemanticResolution::Resolved {
                    value: PathResolution::BoundedPathSet { roots, may_escape: false },
                } if roots.contains(&dist.display().to_string())
                    && roots.contains(&f.work.join("a.py").display().to_string()))
        }));
    }

    let outside = f.root.join("outside");
    fs::write(&outside, "outside").unwrap();
    symlink(&outside, dist.join("second")).unwrap();
    let mut policy = PolicyConfig::default();
    policy.mutation_path_exemptions.clear();
    let r = ShellQueryCore::with_policy(policy).check(f.request("python3 -m build --wheel", 1));
    assert_eq!(r.decision, Decision::NeedApproval, "{:?}", r.reasons);
    assert!(r.decision_trace.path_targets.iter().any(|fact| {
        matches!(&fact.resolution, SemanticResolution::Resolved {
            value: PathResolution::BoundedPathSet { roots, may_escape: false },
        } if roots.contains(&outside.display().to_string()))
    }));
}

#[test]
fn unresolved_and_directory_links_do_not_prove_a_regular_file_write() {
    let f = Fixture::new();
    let dist = f.work.join("dist");
    fs::create_dir(&dist).unwrap();
    let link = dist.join("ref");
    for target in ["missing", "ref", ".."] {
        symlink(target, &link).unwrap();
        let r = f.check("python3 -m build --wheel");
        assert_eq!(
            r.decision,
            Decision::NeedApproval,
            "{target}: {:?}",
            r.reasons
        );
        fs::remove_file(&link).unwrap();
    }
}

#[test]
fn explicit_deny_and_sibling_scripts_survive_registered_module_resolution() {
    let f = Fixture::new();
    for (command, rule) in [
        (
            "python3 -m py_compile a.py",
            RuleId::NonShellScriptExecution,
        ),
        ("python3 -m py_compile a.py; rm a.py", RuleId::FileDeletion),
    ] {
        let mut policy = PolicyConfig::default();
        policy
            .rule_policy
            .rules
            .insert(rule, RulePolicyEntry::new(RuleAction::Deny));
        assert_eq!(
            ShellQueryCore::with_policy(policy)
                .check(f.request(command, 1))
                .decision,
            Decision::Deny
        );
    }

    for command in [
        "python3 -m py_compile a.py; python3 -c 'print(1)'",
        "python3 -m py_compile a.py; python3 -m caushell_unregistered_module",
        "python3 -m json.tool --unsupported-flag input.json output.json",
    ] {
        let result = f.check(command);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn output_families_resolve_physical_roots() {
    let f = Fixture::new();
    symlink("/outside/cache", f.work.join("__pycache__")).unwrap();
    assert_eq!(
        f.check("python3 -m py_compile a.py").decision,
        Decision::NeedApproval
    );
    fs::remove_file(f.work.join("__pycache__")).unwrap();
    for command in [
        "PYTHONPYCACHEPREFIX=cache python3 -m py_compile a.py",
        "PYTHONPYCACHEPREFIX= python3 -m py_compile a.py",
        "python3 -B -m py_compile a.py",
        "python3 -E -m py_compile a.py",
    ] {
        let result = f.check(command);
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
    }
    let mut request = f.request(
        "PYTHONPYCACHEPREFIX=\"$UNKNOWN\" python3 -m py_compile a.py",
        1,
    );
    request.shell_state_before = request
        .shell_state_before
        .with_opaque_dynamic_variable("UNKNOWN", "$RUNTIME", false);
    assert_eq!(
        ShellQueryCore::new().check(request).decision,
        Decision::NeedApproval
    );
}
