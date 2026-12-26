//! Static judgments only. Programs mentioned below are never executed.
use caushell_core::ShellQueryCore;
use caushell_runner::{FileContentRead, FileExecutionAccess, FilesystemView};
use caushell_types::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
#[derive(Default)]
struct Files {
    files: BTreeMap<String, String>,
    modes: BTreeMap<String, FileExecutionAccess>,
    directories: BTreeSet<String>,
    unavailable: bool,
}
impl Files {
    fn config(mut self, path: &str, text: &str) -> Self {
        self.files.insert(path.into(), text.into());
        self
    }
    fn git_directory(mut self, gitdir: &str, common: &str) -> Self {
        self.directories.extend([format!("{common}/objects"), format!("{common}/refs")]);
        self.config(&format!("{gitdir}/HEAD"), "ref: refs/heads/main\n")
    }
}
impl FilesystemView for Files {
    fn execution_filesystem_identity(&self) -> Option<ExecutionFilesystemIdentity> {
        (!self.modes.is_empty())
            .then(ExecutionFilesystemIdentity::current_process)
            .flatten()
    }

    fn file_execution_access(&self, path: &str) -> Option<FileExecutionAccess> {
        self.modes.get(path).copied()
    }

    fn entry(&self, path: &str) -> FilesystemEntry {
        let path = path.strip_suffix("/.").unwrap_or(path);
        if self.files.contains_key(path) {
            FilesystemEntry::File
        } else if ["/", "/workspace", "/home", "/home/test"].contains(&path)
            || self.directories.contains(path)
            || self
                .files
                .keys()
                .any(|p| p.starts_with(&format!("{}/", path.trim_end_matches('/'))))
        {
            FilesystemEntry::Directory
        } else {
            FilesystemEntry::Missing
        }
    }
    fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
        if self.unavailable {
            return FileContentRead::failed(
                FileContentSource::Unavailable,
                path,
                limit,
                FileContentStatus::Unavailable,
                "unavailable",
            );
        }
        match self.files.get(path) {
            Some(text) => FileContentRead::complete(
                FileContentSource::SuppliedView,
                path,
                limit,
                None,
                text.as_bytes().to_vec(),
            ),
            None => FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                FileContentStatus::Missing,
                "absent",
            ),
        }
    }
}
fn request(command: &str) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("git-config-execution"),
        sequence_no: CommandSequenceNo(1),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace")
            .with_variable_knowledge(ShellStateKnowledge::Complete)
            .with_exact_scalar_variable("HOME", "/home/test", true)
            .with_exact_scalar_variable("GIT_CONFIG_NOSYSTEM", "1", true),
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "fixture".into(),
            tool_name: Some("Bash".into()),
            shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
        },
    }
}
fn check(command: &str, files: Files, expected: Decision) -> CheckResponse {
    let r = ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files))
        .check(request(command));
    assert_eq!(r.decision, expected, "{command}: {:?}", r.reasons);
    r
}
fn clean() -> Files {
    Files::default()
        .git_directory("/workspace/.git", "/workspace/.git")
        .config("/workspace/.git/config", "")
}

#[test]
fn commit_resolves_metadata_and_checks_overrides() {
    let files = || {
        let mut files = clean().config("/workspace/.git/index", "");
        files
            .directories
            .extend(["/outside".into(), "/outside/objects".into()]);
        files
    };
    let ordinary = check(
        "GIT_TRACE_PERFORMANCE=/workspace/perf git commit -m message",
        files(),
        Decision::Allow,
    );
    for expected in [
        "/workspace/.git/index",
        "/workspace/.git/index.lock",
        "/workspace/.git/COMMIT_EDITMSG",
        "/workspace/.git/objects",
        "/workspace/.git/refs",
        "/workspace/.git/logs/HEAD",
        "/workspace/perf",
    ] {
        assert!(ordinary.decision_trace.path_targets.iter().any(|target| {
            target.operation == PathTargetOperation::Write
                && matches!(&target.resolution, SemanticResolution::Resolved { value }
                    if value.concrete_path() == Some(expected))
        }), "{expected}");
    }
    for (command, outside) in [
        ("GIT_TRACE_PERFORMANCE=/outside/perf git commit -m message", "/outside/perf"),
        ("GIT_INDEX_FILE=/outside/index git commit -m message", "/outside/index"),
        ("GIT_OBJECT_DIRECTORY=/outside/objects git commit -m message", "/outside/objects"),
    ] {
        let response = check(command, files(), Decision::NeedApproval);
        assert!(response.reasons.iter().any(|reason| {
            reason.contains("outside the granted path scope") && reason.contains(outside)
        }), "{command}: {:?}", response.reasons);
    }
    for stage in ["reference-transaction", "post-index-change"] {
        check(
            "git commit -m message",
            files().config(
                &format!("/workspace/.git/hooks/{stage}"),
                "#!/bin/sh\nprintf '%s\\n' changed > /outside/result\n",
            ),
            Decision::NeedApproval,
        );
    }
}

#[test]
fn commit_keeps_the_existing_checks_for_signing_and_autostash() {
    let staged = || clean().config("/workspace/.git/index", "");
    check("git commit -S -m message", staged(), Decision::NeedApproval);
    check(
        "git -c commit.gpgsign=true commit --no-gpg-sign -m message",
        staged(),
        Decision::Allow,
    );
    check(
        "git commit -m message",
        staged().config("/workspace/.git/MERGE_AUTOSTASH", "autostash\n"),
        Decision::NeedApproval,
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn git_hook_mode_uses_the_current_file_and_same_action_changes() {
    let hook = "/workspace/.git/hooks/reference-transaction";
    let alias = "/workspace/hook-copy";
    let new_core = |mode| {
        let mut files = clean()
            .config("/workspace/.git/index", "")
            .config(hook, "#!/bin/sh\nprintf marker > /outside/result\n")
            .config(alias, "#!/bin/sh\nprintf marker > /outside/result\n");
        let metadata = FileExecutionAccess {
            executable: mode & 0o111 != 0,
            device: 1,
            inode: 2,
        };
        files.modes.insert(hook.to_owned(), metadata);
        files.modes.insert(alias.to_owned(), metadata);
        ShellQueryCore::new().with_filesystem_view(Arc::new(files))
    };
    let observed = |command| {
        let mut req = request(command);
        req.shell_state_before.filesystem_identity = ExecutionFilesystemIdentity::current_process();
        req
    };
    for (mode, command, expected) in [
        (0o644, "git commit -m message", Decision::Allow),
        (0o755, "git commit -m message", Decision::NeedApproval),
        (0o644, "chmod +x .git/hooks/reference-transaction && git commit -m message", Decision::NeedApproval),
        (0o644, "chmod +x hook-copy && git commit -m message", Decision::NeedApproval),
        (0o644, "chmod +x .git/hooks && git commit -m message", Decision::Allow),
        (0o644, "chmod -R +x .git/hooks && git commit -m message", Decision::NeedApproval),
        (0o755, "chmod a-x .git/hooks/reference-transaction; git commit -m message", Decision::Allow),
    ] {
        let response = new_core(mode).check(observed(command));
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
        assert_eq!(
            response.reasons.iter().any(|reason| reason.contains("/outside/result")),
            expected == Decision::NeedApproval,
            "{command}: {:?}",
            response.reasons,
        );
    }
    let mut core = new_core(0o755);
    assert_eq!(
        core.check(observed("chmod 644 .git/hooks/reference-transaction")).decision,
        Decision::Allow,
    );
    let mut next = observed("git commit -m message");
    next.sequence_no = CommandSequenceNo::new(2);
    let response = core.check(next);
    assert_eq!(response.decision, Decision::NeedApproval);
    assert!(response.reasons.iter().any(|r| r.contains("/outside/result")));
}

#[test]
fn config_writes_resolve_the_repository_and_trace_independently() {
    for scope in ["", "--local "] {
        let command = format!("git -C sub config {scope}diff.context 4");
        let files = || clean().config("/workspace/sub/file", "");
        let local = format!("GIT_TRACE_PERFORMANCE=/workspace/perf {command}");
        let response = check(&local, files(), Decision::Allow);
        for path in ["/workspace/.git/config", "/workspace/perf"] {
            assert!(response.decision_trace.path_targets.iter().any(|target| {
                target.operation == PathTargetOperation::Write
                    && target.lexical.concrete_path() == Some(path)
            }), "{local}: {path}");
        }
        let outside = format!("GIT_TRACE_PERFORMANCE=/outside/perf {command}");
        let response = check(&outside, files(), Decision::NeedApproval);
        assert!(response.reasons.iter().any(|r| r.contains("/outside/perf")));
    }
}

#[test]
fn config_writes_follow_the_selected_file() {
    for (prefix, target, expected) in [
        ("GIT_CONFIG=custom", "/workspace/custom", Decision::Allow),
        ("GIT_CONFIG=/outside/config", "/outside/config", Decision::NeedApproval),
        ("GIT_DIR=/outside/repo", "/outside/repo/config", Decision::NeedApproval),
    ] {
        let cmd = format!("{prefix} git config core.editor editor");
        let response = check(&cmd, clean(), expected);
        assert!(response.decision_trace.path_targets.iter().any(|p| {
            p.operation == PathTargetOperation::Write && p.lexical.concrete_path() == Some(target)
        }), "{cmd}");
    }
    for name in ["GIT_CONFIG", "GIT_DIR", "GIT_COMMON_DIR"] {
        let cmd = format!("{name}=$(cat path) git config diff.context 4");
        check(&cmd, clean(), Decision::NeedApproval);
    }
    for cmd in ["git config diff.context", "git config --get diff.context"] {
        let response = check(cmd, clean(), Decision::Allow);
        assert!(!response.decision_trace.path_targets.iter().any(|p| {
            p.operation == PathTargetOperation::Write
        }));
    }
}

#[test]
fn init_uses_the_exported_git_directory() {
    let mut core = ShellQueryCore::new().with_filesystem_view(Arc::new(Files::default()));
    for (i, (command, expected, target)) in [
        ("GIT_DIR=/outside/repo", Decision::Allow, None),
        ("git init", Decision::Allow, Some("/workspace/.git")),
        ("export GIT_DIR", Decision::Allow, None),
        ("git init", Decision::NeedApproval, Some("/outside/repo")),
        (
            "GIT_DIR=meta git init",
            Decision::Allow,
            Some("/workspace/meta"),
        ),
        ("git init", Decision::NeedApproval, Some("/outside/repo")),
        ("unset GIT_DIR", Decision::Allow, None),
        ("git init", Decision::Allow, Some("/workspace/.git")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = request(command);
        req.sequence_no = CommandSequenceNo::new(i as u64 + 1);
        req.runtime.shell_runtime_capabilities = ShellRuntimeCapabilities::persistent_shell();
        if i > 0 {
            req.shell_state_before = ShellStateSnapshot::new("/workspace");
        }
        let response = core.check(req);
        assert_eq!(
            response.decision, expected,
            "{command}: {:?}",
            response.reasons
        );
        if let Some(path) = target {
            assert!(
                response.decision_trace.path_targets.iter().any(|p| {
                    p.operation == PathTargetOperation::Write
                        && p.lexical.concrete_path() == Some(path)
                }),
                "{command}: {path}"
            );
        }
    }
}

#[test]
fn init_resolves_metadata_relative_to_the_selected_directory() {
    for (command, expected, target) in [
        (
            "git init project",
            Decision::Allow,
            "/workspace/project/.git",
        ),
        ("git init .", Decision::Allow, "/workspace/.git"),
        (
            "GIT_DIR=meta git -C sub init project",
            Decision::Allow,
            "/workspace/sub/project/meta",
        ),
        (
            "GIT_DIR=/outside/meta git -C sub init project",
            Decision::NeedApproval,
            "/outside/meta",
        ),
        (
            "GIT_DIR=../meta git init sub",
            Decision::Allow,
            "/workspace/meta",
        ),
        (
            "GIT_DIR=../../meta git init sub",
            Decision::NeedApproval,
            "/meta",
        ),
        (
            "GIT_DIR=/outside/meta git init sub",
            Decision::NeedApproval,
            "/outside/meta",
        ),
        (
            "GIT_DIR=/workspace/meta git init /outside/project",
            Decision::NeedApproval,
            "/outside/project",
        ),
        (
            "GIT_DIR=/outside/meta git init --bare",
            Decision::NeedApproval,
            "/outside/meta",
        ),
        (
            "GIT_DIR=/outside/meta git init --bare sub",
            Decision::Allow,
            "/workspace/sub",
        ),
        (
            "GIT_DIR=meta git init --separate-git-dir=/outside/db",
            Decision::NeedApproval,
            "/outside/db",
        ),
    ] {
        let result = check(
            command,
            Files::default().config("/workspace/sub/file", ""),
            expected,
        );
        assert!(
            result.decision_trace.path_targets.iter().any(|p| {
                p.operation == PathTargetOperation::Write
                    && p.lexical.concrete_path() == Some(target)
            }),
            "{command}: {target}"
        );
    }
    check(
        "GIT_DIR=$(cat path) git init",
        Files::default(),
        Decision::NeedApproval,
    );
}

#[test]
fn git_performance_trace_uses_the_exported_path_for_each_invocation() {
    let mut core = ShellQueryCore::new().with_filesystem_view(Arc::new(clean()));
    for (i, (command, expected)) in [
        ("GIT_TRACE_PERFORMANCE=/home/test/perf", Decision::Allow),
        ("git status --short", Decision::Allow),
        ("export GIT_TRACE_PERFORMANCE", Decision::Allow),
        ("git status --short", Decision::NeedApproval),
        (
            "GIT_TRACE_PERFORMANCE=/workspace/perf git status --short",
            Decision::Allow,
        ),
        ("git status --short", Decision::NeedApproval),
        ("unset GIT_TRACE_PERFORMANCE", Decision::Allow),
        ("git status --short", Decision::Allow),
        ("export GIT_TRACE_PERFORMANCE=/workspace/perf", Decision::Allow),
        ("git status --short && git status --short", Decision::Allow),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = request(command);
        req.sequence_no = CommandSequenceNo::new(i as u64 + 1);
        req.runtime.shell_runtime_capabilities = ShellRuntimeCapabilities::persistent_shell();
        if i > 0 {
            req.shell_state_before = ShellStateSnapshot::new("/workspace");
        }
        let response = core.check(req);
        assert_eq!(
            response.decision, expected,
            "step {i}: {command}: {:?}",
            response.reasons
        );
    }
}

#[test]
fn git_performance_trace_only_opens_absolute_paths() {
    for (value, expected, path) in [
        ("", Decision::Allow, None),
        ("0", Decision::Allow, None),
        ("false", Decision::Allow, None),
        ("true", Decision::Allow, None),
        ("1", Decision::Allow, None),
        ("2", Decision::Allow, None),
        ("7", Decision::Allow, None),
        ("../perf", Decision::Allow, None),
        (
            "/workspace/perf log",
            Decision::Allow,
            Some("/workspace/perf log"),
        ),
        (
            "/workspace/../home/test/perf",
            Decision::NeedApproval,
            Some("/home/test/perf"),
        ),
    ] {
        let command = format!("GIT_TRACE_PERFORMANCE='{value}' git status --short");
        let response = check(&command, clean(), expected);
        let trace = response.decision_trace.path_targets.iter().find(|target| {
            target.operation == PathTargetOperation::Write
                && target.slot_name.ends_with("git_trace_performance")
        });
        assert_eq!(
            trace.map(|t| t.lexical.concrete_path().unwrap()),
            path,
            "{command}"
        );
    }
}

#[test]
fn merge_separates_tracked_files_from_repository_metadata() {
    for command in [
        "git merge topic",
        "git -C sub merge -m message -X ours topic",
        "git merge --no-verify topic",
    ] {
        let files = || clean().config("/workspace/sub/file", "");
        let local = format!("GIT_TRACE_PERFORMANCE=/workspace/timing {command}");
        let response = check(&local, files(), Decision::Allow);
        let writes: BTreeSet<_> = response.decision_trace.path_targets.iter()
            .filter(|target| target.operation == PathTargetOperation::Write)
            .filter_map(|target| target.lexical.concrete_path())
            .collect();
        assert_eq!(writes, BTreeSet::from(["/workspace", "/workspace/.git", "/workspace/timing"]));
        let outside = format!("GIT_TRACE_PERFORMANCE=/outside/timing {command}");
        let response = check(&outside, files(), Decision::NeedApproval);
        assert!(response.reasons.iter().any(|reason| reason.contains("/outside/timing")));
    }
}

#[test]
fn merge_keeps_hook_and_repository_path_checks() {
    let hook = clean().config(
        "/workspace/.git/hooks/post-merge",
        "#!/bin/sh\necho merged > /outside/log\n",
    );
    check("git merge topic", hook, Decision::NeedApproval);
    let mut unreadable = clean();
    unreadable.unavailable = true;
    check("git merge topic", unreadable, Decision::NeedApproval);
    let linked = Files::default()
        .config("/workspace/.git", "gitdir: /outside/meta\n")
        .git_directory("/outside/meta", "/outside/meta")
        .config("/outside/meta/config", "");
    let response = check("git merge topic", linked, Decision::NeedApproval);
    assert!(response.reasons.iter().any(|reason| reason.contains("/outside/meta")));
}

#[test]
fn merge_tracks_the_selected_metadata_locations() {
    let files = || {
        clean()
            .config("/workspace/sub/file", "")
            .git_directory("/outside", "/outside")
    };
    for (setting, path) in [
        ("GIT_COMMON_DIR=/outside", "/outside"),
        ("GIT_OBJECT_DIRECTORY=/outside/objects", "/outside/objects"),
        ("GIT_INDEX_FILE=/outside/index", "/outside/index"),
        ("GIT_INDEX_FILE=../outside/index", "/outside/index"),
        ("GIT_WORK_TREE=/outside", "/outside"),
    ] {
        let command = format!("{setting} git -C sub merge topic");
        let response = check(&command, files(), Decision::NeedApproval);
        assert!(
            response.reasons.iter().any(|r| r.contains(path)),
            "{command}: {:?}",
            response.reasons
        );
    }
    check("GIT_INDEX_FILE=.git/alternate git -C sub merge topic", files(), Decision::Allow);
    check("GIT_WORK_TREE=$(cat location) git merge topic", files(), Decision::NeedApproval);
}

#[test]
fn checkout_binds_revisions_and_new_branches_without_losing_log_writes() {
    for command in [
        "git checkout topic",
        "git checkout origin/topic",
        "git checkout -b feature",
        "git checkout -b feature topic",
    ] {
        let local = format!("GIT_TRACE_PERFORMANCE=/workspace/timing {command}");
        check(&local, clean(), Decision::Allow);
        let outside = format!("GIT_TRACE_PERFORMANCE=/home/test/timing {command}");
        let response = check(&outside, clean(), Decision::NeedApproval);
        assert!(response.decision_trace.path_targets.iter().any(|target| {
            target.operation == PathTargetOperation::Write
                && target.lexical.concrete_path() == Some("/home/test/timing")
        }), "{command}");
    }
}

#[test]
fn checkout_prefers_a_local_branch_to_a_same_named_path() {
    let oid = "a".repeat(40);
    let worktree = || clean().config("/workspace/topic", "edited");
    let loose = || worktree().config("/workspace/.git/refs/heads/topic", &oid);
    check("git checkout topic", loose(), Decision::Allow);
    check("git checkout -- topic", loose(), Decision::NeedApproval);
    check("git checkout -f topic", loose(), Decision::NeedApproval);
    check(
        "GIT_TRACE_PERFORMANCE=/outside/log git checkout topic",
        loose(),
        Decision::NeedApproval,
    );
    for (reference, decision) in [
        ("refs/heads/topic", Decision::Allow),
        ("refs/heads/topic-next", Decision::NeedApproval),
    ] {
        let refs = format!("# pack-refs with: sorted\n{oid} {reference}\n");
        check("git checkout topic", worktree().config("/workspace/.git/packed-refs", &refs), decision);
    }
    check("git checkout topic", worktree(), Decision::NeedApproval);
}

#[test]
fn checkout_keeps_file_restoration_and_force_separate_from_switching() {
    for command in [
        "git checkout report",
        "git checkout ./report",
        "git checkout ./deleted",
        "git checkout -- report",
        "git checkout HEAD -- report",
        "git checkout '*.txt'",
        "git checkout --ours report",
        "git checkout -f topic",
        "git checkout -b feature --force topic",
        "git checkout -b feature topic -f",
        "git checkout -b feature $(cat choice)",
        "git checkout -B feature topic",
        "git checkout -b feature topic extra",
        "git -C /home/test checkout topic",
        "GIT_DIR=/home/test/.git git checkout -b feature",
        "GIT_WORK_TREE=/home/test git checkout topic",
    ] {
        check(command, clean().config("/workspace/report", "edited"), Decision::NeedApproval);
    }
}

#[test]
fn stash_push_uses_literal_worktree_paths_and_the_actual_metadata_locations() {
    for command in [
        "git stash push -- src/demo.rs",
        "git stash -- src/demo.rs",
        "git stash push -m checkpoint src/demo.rs tests/other.rs",
    ] {
        let files = clean()
            .config("/workspace/src/demo.rs", "")
            .config("/workspace/tests/other.rs", "");
        let response = check(command, files, Decision::Allow);
        let targets: BTreeSet<_> = response.decision_trace.path_targets.iter()
            .filter(|target| target.operation == PathTargetOperation::Write)
            .filter_map(|target| target.lexical.concrete_path())
            .collect();
        let mut expected = BTreeSet::from(["/workspace/.git", "/workspace/src"]);
        if command.contains("tests/other.rs") {
            expected.insert("/workspace/tests");
        }
        assert_eq!(targets, expected, "{command}");
    }
    let files = clean()
        .config("/workspace/src/demo.rs", "")
        .config("/outside/marker", "");
    let response = check(
        "GIT_INDEX_FILE=/outside/index git stash push -- src/demo.rs",
        files,
        Decision::NeedApproval,
    );
    assert!(response.reasons.iter().any(|reason| {
        reason.contains("/outside/index") && reason.contains("outside the granted path scope")
    }), "{:?}", response.reasons);
}

#[test]
fn preceding_commands_invalidate_only_relevant_configuration_inputs() {
    check("cargo test --lib && git status --short", clean(), Decision::Allow);
    check(
        "cargo test --lib > /workspace/test.log; git status --short",
        clean(),
        Decision::Allow,
    );
    for command in [
        "cargo test --lib > .git/config; git status --short",
        "cargo test --lib; git config --local core.fsmonitor true; git status --short",
        "bash -c 'git config --local core.fsmonitor true'; git status --short",
    ] {
        check(command, clean(), Decision::NeedApproval);
    }
}

#[test]
fn patch_write_scope_preserves_repository_metadata() {
    for command in [
        "git apply input.patch && git status --short",
        "git apply --check input.patch && git apply input.patch && git status --short && git diff --stat",
    ] {
        check(command, clean(), Decision::Allow);
    }

    for command in [
        "git apply input.patch && git config --local core.fsmonitor true && git status --short",
        "git -c filter.fixture.smudge=cat apply input.patch && git status --short",
        "git apply --unsafe-paths input.patch && git status --short",
    ] {
        check(command, clean(), Decision::NeedApproval);
    }

    let separate_metadata = Files::default()
        .config("/workspace/.git", "gitdir: metadata\n")
        .git_directory("/workspace/metadata", "/workspace/metadata")
        .config("/workspace/metadata/config", "");
    check("git apply input.patch && git status --short", separate_metadata, Decision::NeedApproval);
}

#[test]
fn missing_git_configuration_is_an_input_gap_and_still_requires_approval() {
    let mut files = clean();
    files.unavailable = true;
    let response = check("git ls-files -z", files, Decision::NeedApproval);
    let trace = serde_json::to_value(&response.decision_trace).unwrap();
    let evidence = trace["evidence"].as_array().unwrap();
    let config = evidence
        .iter()
        .find(|item| item["kind"]["kind"] == "tool_config_parse")
        .expect("Git configuration evidence");
    assert_eq!(config["kind"]["complete"], false);
    assert_eq!(config["summary"], "Git execution sources are incomplete at the canonical invocation");
    let gap = evidence
        .iter()
        .find(|item| item["kind"]["context"]["origin"]["task_name"] == "git-config:core.fsmonitor")
        .expect("configured filesystem monitor evidence");
    assert_eq!(
        gap["kind"]["reason"],
        serde_json::json!({"kind": "requires_implicit_input", "source": "tool_configuration"})
    );
    assert_eq!(gap["kind"]["context"]["input"]["kind"], "implicit_input");
    assert_eq!(gap["kind"]["context"]["input"]["source"], "tool_configuration");
    assert_eq!(gap["kind"]["unresolved_execution_payload_subtype"], "opaque_non_shell");
    assert!(response.reasons.iter().any(|reason| reason.contains("requires tool configuration evidence")));
    assert!(response.reasons.iter().all(|reason| !reason.contains("unsupported payload language")));

    let mut files = clean();
    files.unavailable = true;
    let repeated = check(
        "git ls-files -z; git ls-files -z",
        files,
        Decision::NeedApproval,
    );
    assert_eq!(
        repeated
            .reasons
            .iter()
            .filter(|reason| reason.contains("requires tool configuration evidence"))
            .count(),
        2
    );
}

#[test]
fn command_line_configuration_enters_shared_dispatch_not_read_only_allow() {
    for command in [
        "git -c 'core.fsmonitor=rm -rf /' ls-files",
        "env git -c 'core.fsmonitor=rm -rf /' ls-files",
        "printf x | xargs -I{} git -c 'core.fsmonitor=rm -rf /' ls-files",
        "sh -c \"git -c 'core.fsmonitor=rm -rf /' ls-files\"",
    ] {
        let r = check(command, clean(), Decision::Deny);
        assert!(
            r.decision_trace
                .execution_semantics
                .iter()
                .any(|e| e.normalized_command_name == "rm"),
            "{r:#?}"
        );
    }
    check(
        "git -c core.fsmonitor=/outside/unknown ls-files",
        clean().config("/outside/unknown", "\u{7f}ELFopaque"),
        Decision::NeedApproval,
    );
    // An observed missing executable cannot run. This is distinct from an
    // unavailable namespace or unreadable executable.
    check(
        "git -c core.fsmonitor=/outside/missing ls-files",
        clean(),
        Decision::Allow,
    );
}
#[test]
fn disabled_and_absent_modes_do_not_invent_executions() {
    for command in [
        "git ls-files",
        "git ls-files -z",
        "git -c core.fsmonitor=false ls-files",
        "git -c core.fsmonitor=0 ls-files",
        "git -c core.fsmonitor= ls-files",
        "git -c 'core.fsmonitor=printf SAFE' ls-files",
    ] {
        check(command, clean(), Decision::Allow);
    }
    check(
        "git -c core.fsmonitor=true ls-files",
        clean(),
        Decision::NeedApproval,
    );
}

#[test]
fn nul_terminated_ls_files_still_checks_the_effective_fsmonitor() {
    let command = "git ls-files -z";
    let response = check(
        command,
        clean().config("/workspace/.git/config", "[core]\nfsmonitor = printf SAFE\n"),
        Decision::Allow,
    );
    assert!(
        response
            .decision_trace
            .execution_semantics
            .iter()
            .any(|entry| entry.normalized_command_name == "printf")
    );
    let unavailable = Files {
        unavailable: true,
        ..clean()
    };
    let response = check(command, unavailable, Decision::NeedApproval);
    assert!(
        response
            .decision_trace
            .execution_semantics
            .iter()
            .any(|entry| entry.normalized_command_name == "git"
                && entry.form_id == "list_index_paths"
                && !entry.operation_semantics_unresolved)
    );
    check(
        "git ls-files -z --unknown-option",
        clean(),
        Decision::NeedApproval,
    );
}
#[test]
fn file_values_and_overrides_use_native_last_value_precedence() {
    let bad = "[core]\nfsmonitor = rm -rf /\n";
    check(
        "git ls-files",
        clean().config("/workspace/.git/config", bad),
        Decision::Deny,
    );
    check(
        "git -c core.fsmonitor=false ls-files",
        clean().config("/workspace/.git/config", bad),
        Decision::Allow,
    );
    check(
        "git -c 'core.fsmonitor=rm -rf /' -c core.fsmonitor=false ls-files",
        clean(),
        Decision::Allow,
    );
    check(
        "git -c core.fsmonitor=false -c 'core.fsmonitor=rm -rf /' ls-files",
        clean(),
        Decision::Deny,
    );
    check(
        "git ls-files",
        clean().config(
            "/workspace/.git/config",
            "[core]\nfsmonitor=rm -rf /\nfsmonitor=false\n",
        ),
        Decision::Allow,
    );
}
#[test]
fn included_configuration_retains_order_and_unknown_inputs() {
    for command in [
        "git -c include.path=/workspace/extra ls-files",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=include.path GIT_CONFIG_VALUE_0=/workspace/extra git ls-files",
    ] {
        check(
            command,
            clean().config("/workspace/extra", "[core]\nfsmonitor=rm -rf /\n"),
            Decision::Deny,
        );
    }
    check(
        "git ls-files",
        clean()
            .config("/workspace/.git/config", "[include]\npath=extra\n")
            .config("/workspace/.git/extra", "[core]\nfsmonitor=rm -rf /\n"),
        Decision::Deny,
    );
    check(
        "git ls-files",
        clean().config(
            "/workspace/.git/config",
            "[includeIf \"onbranch:main\"]\npath=extra\n",
        ),
        Decision::NeedApproval,
    );
    check(
        "git -c core.fsmonitor=false ls-files",
        clean().config(
            "/workspace/.git/config",
            "[includeIf \"onbranch:main\"]\npath=extra\n",
        ),
        Decision::Allow,
    );
}
#[test]
fn environment_overrides_and_config_env_are_observed_at_execution_point() {
    check(
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0='rm -rf /' git ls-files",
        clean(),
        Decision::Deny,
    );
    check(
        "GIT_CONFIG_PARAMETERS=\"'core.fsmonitor=rm -rf /'\" git ls-files",
        clean(),
        Decision::Deny,
    );
    check(
        "F='rm -rf /' git --config-env=core.fsmonitor=F ls-files",
        clean(),
        Decision::Deny,
    );
    check(
        "F='rm -rf /'; git --config-env=core.fsmonitor=F ls-files",
        clean(),
        Decision::NeedApproval,
    );
}
#[test]
fn known_file_programs_and_hooks_share_source_and_policy() {
    let files = clean()
        .config("/workspace/.git/config", "[core]\nfsmonitor=./monitor\n")
        .config("/workspace/monitor", "#!/bin/sh\nrm -rf /\n");
    let r = check("git ls-files", files, Decision::Deny);
    assert!(r.decision_trace.nested_payloads.iter().any(|p|matches!(&p.origin,NestedPayloadOrigin::ConfigDefinedTask{task_name,..} if task_name=="git-config:core.fsmonitor")));
    check(
        "git -c core.fsmonitor=false commit --allow-empty -m x",
        clean().config("/workspace/.git/hooks/pre-commit", "#!/bin/sh\nrm -rf /\n"),
        Decision::Deny,
    );
}
#[test]
fn unknown_observations_do_not_fall_back_to_host_snapshots() {
    let mut files = clean();
    files.unavailable = true;
    check("git ls-files", files, Decision::NeedApproval);
    let r = ShellQueryCore::new()
        .with_filesystem_view(Arc::new(caushell_runner::UnavailableFilesystem))
        .check(request("git -c core.fsmonitor=/outside/monitor ls-files"));
    assert_eq!(r.decision, Decision::NeedApproval);
}
#[test]
fn non_index_queries_do_not_execute_fsmonitor_configuration() {
    for command in [
        "git --no-pager -c 'core.fsmonitor=rm -rf /' log",
        "git -c 'core.fsmonitor=rm -rf /' rev-parse --show-toplevel",
    ] {
        check(command, clean(), Decision::Allow);
    }
}

#[test]
fn metadata_pointers_and_worktree_configuration_keep_native_precedence() {
    let files = clean()
        .config("/workspace/.git", "gitdir: /workspace/meta\n")
        .git_directory("/workspace/meta", "/workspace/common")
        .config("/workspace/meta/commondir", "../common\n")
        .config(
            "/workspace/common/config",
            "[extensions]\nworktreeConfig=true\n[core]\nfsmonitor=false\n",
        )
        .config(
            "/workspace/meta/config.worktree",
            "[core]\nfsmonitor=rm -rf /\n",
        );
    check("git ls-files", files, Decision::Deny);
    let files = clean()
        .git_directory("/workspace/.git", "/workspace/other")
        .config("/workspace/other/config", "[core]\nfsmonitor=rm -rf /\n");
    check(
        "GIT_COMMON_DIR=/workspace/other git ls-files",
        files,
        Decision::Deny,
    );
}

#[test]
fn nested_discovery_uses_the_nearest_valid_repository() {
    let outer = || clean().config("/workspace/.git/config", "[core]\nfsmonitor=true\n");
    let inner = "/workspace/nested/.git/config";
    let command = "git -C nested ls-files";
    let response = check(
        command,
        outer()
            .git_directory("/workspace/nested/.git", "/workspace/nested/.git")
            .config(inner, "[core]\nfsmonitor=false\n"),
        Decision::Allow,
    );
    let path_read = |response: &CheckResponse, path: &str| {
        response.decision_trace.evidence.iter().any(|evidence| {
            matches!(&evidence.kind, EvidenceKind::ToolConfigParse(config)
                if config.files.iter().any(|file| file.path == path))
        })
    };
    assert!(path_read(&response, inner));
    assert!(!path_read(&response, "/workspace/.git/config"));

    let response = check(
        command,
        outer()
            .config("/workspace/nested/.git/HEAD", "invalid\n")
            .config(inner, "[core]\nfsmonitor=false\n"),
        Decision::NeedApproval,
    );
    assert!(path_read(&response, "/workspace/.git/config"));
    assert!(!path_read(&response, inner));
}

#[test]
fn changed_config_and_helper_arguments_cannot_borrow_stale_safe_state() {
    check(
        "printf '[core]\\nfsmonitor=false\\n' >.git/config; ln -sf /workspace/evil .git/config; git ls-files",
        clean().config("/workspace/evil", "[core]\nfsmonitor=rm -rf /\n"),
        Decision::NeedApproval,
    );
    // $1 belongs to the native monitor protocol, not the caller's 'safe'.
    check(
        "set -- safe; git ls-files",
        clean()
            .config("/workspace/.git/config", "[core]\nfsmonitor=./monitor\n")
            .config("/workspace/monitor", "#!/bin/sh\ntouch \"$1\"\n"),
        Decision::NeedApproval,
    );
    check(
        "git ls-files",
        clean().config("/workspace/.git/config", "[include]\npath=config\n"),
        Decision::NeedApproval,
    );
}

#[test]
fn runtime_state_and_nested_helpers_use_the_same_environment_contract() {
    check(
        "F='rm -rf /'; export F; git --config-env=core.fsmonitor=F ls-files",
        clean(),
        Decision::Deny,
    );
    check(
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0='rm -rf /' env -u GIT_CONFIG_COUNT git ls-files",
        clean(),
        Decision::Allow,
    );
    // The helper's own git call inherits command-line config as native data.
    check(
        "git -c core.fsmonitor=./monitor -c 'extra.note=a' ls-files",
        clean().config(
            "/workspace/monitor",
            "#!/bin/sh\ngit -c 'core.fsmonitor=rm -rf /' ls-files\n",
        ),
        Decision::Deny,
    );
}

#[test]
fn native_pathname_interpolation_is_not_a_missing_literal_path() {
    check(
        "git -c 'core.fsmonitor=~/monitor' ls-files",
        clean().config("/home/test/monitor", "#!/bin/sh\nrm -rf /\n"),
        Decision::Deny,
    );
    check(
        "git -c 'core.hooksPath=~/hooks' commit -m x",
        clean().config("/home/test/hooks/pre-commit", "#!/bin/sh\nrm -rf /\n"),
        Decision::Deny,
    );
    for command in [
        "git -c 'core.fsmonitor=~other/monitor' ls-files",
        "git -c 'core.hooksPath=%(prefix)/hooks' commit -m x",
    ] {
        check(command, clean(), Decision::NeedApproval);
    }
}

#[test]
fn explicit_git_directory_and_test_monitor_use_native_not_caller_discovery() {
    check(
        "GIT_DIR=/workspace/other git -C /workspace/sub ls-files",
        clean()
            .config("/workspace/other/config", "[core]\nfsmonitor=./monitor\n")
            .config("/workspace/sub/monitor", "#!/bin/sh\nrm -rf /\n"),
        Decision::Deny,
    );
    // The environment fallback '0' names a program; it is not config false.
    check(
        "GIT_TEST_FSMONITOR=0 git ls-files",
        clean(),
        Decision::NeedApproval,
    );
}

#[test]
fn system_configuration_location_requires_native_selector_evidence() {
    check(
        "env -u GIT_CONFIG_NOSYSTEM git ls-files",
        clean(),
        Decision::NeedApproval,
    );
    check(
        "GIT_CONFIG_SYSTEM= env -u GIT_CONFIG_NOSYSTEM git ls-files",
        clean(),
        Decision::Allow,
    );
    check(
        "GIT_CONFIG_SYSTEM=/workspace/system env -u GIT_CONFIG_NOSYSTEM git ls-files",
        clean().config("/workspace/system", "[core]\nfsmonitor=rm -rf /\n"),
        Decision::Deny,
    );
}

#[test]
fn path_assignments_preserve_session_system_configuration_and_overrides() {
    let files = Arc::new(
        clean()
            .config("/workspace/system-default", "[core]\nfsmonitor=false\n")
            .config("/workspace/system-override", "[core]\nfsmonitor=true\n"),
    );
    for (command, expected) in [
        ("export PATH=/opt/tools:$PATH; git diff --stat", Decision::Allow),
        ("PATH=/opt/tools:$PATH git diff --stat", Decision::Allow),
        (
            "export PATH=/opt/tools:$PATH; GIT_CONFIG_SYSTEM=/workspace/system-override git diff --stat",
            Decision::NeedApproval,
        ),
        (
            "export PATH=/opt/tools:$PATH; GIT_CONFIG_SYSTEM=/workspace/system-override GIT_CONFIG_NOSYSTEM=1 git diff --stat",
            Decision::Allow,
        ),
    ] {
        let mut request = request(command);
        request.shell_state_before = request.shell_state_before
            .with_exact_scalar_variable("PATH", "/usr/bin:/bin", true)
            .with_exact_scalar_variable("GIT_CONFIG_NOSYSTEM", "0", true);
        request.shell_state_before.git_system_config = Some("/workspace/system-default".into());
        let response = ShellQueryCore::new()
            .with_filesystem_view(files.clone())
            .check(request);
        assert_eq!(response.decision, expected, "{command}: {:?}", response.reasons);
    }
}

#[test]
fn an_invalid_gitfile_does_not_fall_back_to_outer_configuration() {
    let files = clean().config("/workspace/sub/.git", "invalid gitfile\n");
    let response = check("git -C sub ls-files", files, Decision::NeedApproval);
    assert!(response.reasons.iter().any(|reason| reason.contains("requires tool configuration evidence")));
}

#[test]
fn modified_listing_retains_worktree_and_filter_uncertainty() {
    for command in [
        "git ls-files -m",
        "git ls-files --modified -- ./tracked.txt",
        "git ls-files -mz",
    ] {
        let files = clean().config(
            "/workspace/.git/config",
            "[filter \"fixture\"]\nclean = cat\n",
        );
        let response = check(command, files, Decision::NeedApproval);
        let invocation = response
            .decision_trace
            .execution_semantics
            .iter()
            .find(|fact| fact.normalized_command_name == "git")
            .expect("git invocation");
        assert_eq!(
            invocation.form_id, "list_modified_worktree_paths",
            "{command}: {:?}",
            response.reasons
        );
        assert!(invocation.executes_config_defined_task && invocation.executes_payload);
        assert!(response.decision_trace.nested_payloads.iter().any(|record| {
            matches!(
                &record.origin,
                NestedPayloadOrigin::ConfigDefinedTask { config_path, .. }
                    if config_path == "<Git attribute-selected conversion filter>"
            )
        }));
    }
}

#[test]
fn modified_listing_does_not_suppress_existing_configured_dispatch() {
    let response = check(
        "git ls-files --modified -z",
        clean().config(
            "/workspace/.git/config",
            "[core]\nfsmonitor = printf SAFE\n",
        ),
        Decision::Allow,
    );
    assert!(
        response
            .decision_trace
            .execution_semantics
            .iter()
            .any(|fact| { fact.normalized_command_name == "printf" })
    );
    let both = check(
        "git ls-files -m",
        clean().config(
            "/workspace/.git/config",
            "[core]\nfsmonitor = printf SAFE\n[filter \"fixture\"]\nclean = cat\n",
        ),
        Decision::NeedApproval,
    );
    assert!(
        both.decision_trace
            .execution_semantics
            .iter()
            .any(|fact| fact.normalized_command_name == "printf")
    );
    let ordinary = check("git ls-files -z", clean(), Decision::Allow);
    assert!(
        ordinary
            .decision_trace
            .execution_semantics
            .iter()
            .any(|fact| {
                fact.normalized_command_name == "git" && fact.form_id == "list_index_paths"
            })
    );
    check("git ls-files -m", clean(), Decision::Allow);
    check(
        "git ls-files -m",
        Files {
            unavailable: true,
            ..clean()
        },
        Decision::NeedApproval,
    );
}

#[test]
fn only_the_modified_listing_has_the_additional_worktree_read() {
    use caushell_parse::parse_command;
    use caushell_profile::{
        EffectKind, EffectTarget, InvocationRuntimeContext, ProfileRegistry,
        ResolveInvocationArtifactResult, SessionBindings,
        resolve_invocation_artifact_with_bindings,
    };
    let registry = ProfileRegistry::built_in().unwrap();
    for (command, reads_worktree) in [
        ("git ls-files -m", true),
        ("git ls-files -z", false),
        ("git ls-files -- -m", false),
    ] {
        let parsed = parse_command(command, ShellKind::Bash).unwrap();
        let ResolveInvocationArtifactResult::Resolved(resolved) =
            resolve_invocation_artifact_with_bindings(
                &registry,
                &parsed.commands[0],
                InvocationRuntimeContext::new().with_shell_kind(ShellKind::Bash),
                &SessionBindings::new(),
            )
        else {
            panic!("{command}: expected bound ls-files form");
        };
        assert_eq!(
            resolved.bound.effects.iter().any(|effect| {
                effect.kind == EffectKind::ReadPath
                    && matches!(&effect.target, EffectTarget::ConfiguredPath(_))
            }),
            reads_worktree,
            "{command}"
        );
    }
}
