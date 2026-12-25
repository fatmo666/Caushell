use std::{collections::BTreeMap, sync::Arc};

use caushell_core::ShellQueryCore;
use caushell_runner::{FileContentRead, FilesystemView};
use caushell_types::*;

#[derive(Default)]
struct Files {
    bytes: Vec<u8>,
    entries: BTreeMap<String, FilesystemEntry>,
    failure: Option<FileContentStatus>,
    corrupt_hash: bool,
}

impl FilesystemView for Files {
    fn entry(&self, path: &str) -> FilesystemEntry {
        self.entries.get(path).cloned().unwrap_or_else(|| {
            if path == "/workspace/bundle.tar" {
                FilesystemEntry::File
            } else if [
                "/",
                "/workspace",
                "/outside",
                "/workspace/cache",
                "/workspace/cache/sub",
                "/outside/cache",
            ]
            .contains(&path)
            {
                FilesystemEntry::Directory
            } else {
                FilesystemEntry::Missing
            }
        })
    }
    fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
        if let Some(status) = self.failure {
            return FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                status,
                "fixture",
            );
        }
        if path != "/workspace/bundle.tar" {
            return FileContentRead::failed(
                FileContentSource::SuppliedView,
                path,
                limit,
                FileContentStatus::Missing,
                "absent",
            );
        }
        let mut read = FileContentRead::complete(
            FileContentSource::SuppliedView,
            path,
            limit,
            None,
            self.bytes.clone(),
        );
        if self.corrupt_hash {
            read.observation.sha256 = Some("invalid".into());
        }
        read
    }
}

fn archive(members: &[(&str, u8, &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, kind, link) in members {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = *kind;
        header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        header[257..265].copy_from_slice(b"ustar\000");
        let sum: u64 = header.iter().map(|c| u64::from(*c)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        bytes.extend(header);
    }
    bytes.resize(bytes.len() + 1024, 0);
    bytes
}

fn request(command: &str, sequence: u64) -> CheckRequest {
    CheckRequest {
        session_id: SessionId::new("archive-members"),
        sequence_no: CommandSequenceNo(sequence),
        command: command.into(),
        shell_kind: ShellKind::Bash,
        shell_state_before: ShellStateSnapshot::new("/workspace")
            .with_variable_knowledge(ShellStateKnowledge::Complete),
        home: Some("/home/test".into()),
        workspace_root: Some("/workspace".into()),
        runtime: RuntimeMetadata {
            runtime_name: "test".into(),
            tool_name: None,
            shell_runtime_capabilities: ShellRuntimeCapabilities::persistent_shell(),
        },
    }
}

fn files() -> Files {
    Files {
        bytes: archive(&[("result.txt", b'0', "")]),
        ..Default::default()
    }
}
fn check(command: &str, files: Files) -> CheckResponse {
    ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files))
        .check(request(command, 1))
}
fn proof(response: &CheckResponse) -> &ArchiveMembersEvidence {
    response
        .decision_trace
        .evidence
        .iter()
        .find_map(|e| match &e.kind {
            EvidenceKind::ArchiveMembers(e) => Some(e),
            _ => None,
        })
        .expect("archive evidence")
}
fn target(response: &CheckResponse, path: &str) {
    assert!(
        response
            .decision_trace
            .path_targets
            .iter()
            .any(|t| t.operation == PathTargetOperation::Write
                && t.lexical.concrete_path() == Some(path)),
        "{response:#?}"
    );
}

#[test]
fn complete_plain_archive_proves_actual_member_targets() {
    for command in [
        "tar -xf bundle.tar",
        "tar xf bundle.tar",
        "tar --extract --file=bundle.tar",
        "tar -xvf bundle.tar",
    ] {
        let result = check(command, files());
        assert_eq!(result.decision, Decision::Allow, "{command}: {result:#?}");
        assert!(proof(&result).complete);
        target(&result, "/workspace/result.txt");
        assert_eq!(
            proof(&result).file.as_ref().unwrap().status,
            FileContentStatus::Complete
        );
    }
}

#[test]
fn downloaded_archive_execution_keeps_origin_after_directory_rename_and_pipeline() {
    let mut view = files();
    view.bytes = archive(&[("source-v1/run", b'0', "")]);
    let mut core = ShellQueryCore::new().with_filesystem_view(Arc::new(view));
    assert_eq!(
        core.check(request(
            "curl -q -o bundle.tar https://example.test/source.tar",
            1
        ))
        .decision,
        Decision::Allow
    );
    let extracted = core.check_with_outcome(request("tar -xf bundle.tar", 2));
    // A prior download is not proof of the current archive bytes. The archive
    // and any later execution must remain conservative until that is observed.
    assert_eq!(
        extracted.response.decision,
        Decision::NeedApproval,
        "{extracted:#?}"
    );
    let receipt = extracted.check_receipt.unwrap();
    core.authorize(&ApprovalRequest {
        check_id: receipt.check_id,
        state_revision: receipt.state_revision,
        approved: true,
        authority: ApprovalAuthority::SimulatedUser,
    })
    .unwrap();
    let renamed = core.check(request("mv source-v1 source", 3));
    assert_ne!(renamed.decision, Decision::Deny, "{renamed:#?}");
    let result = core.check(request("cd /workspace/source && ./run 2>&1 | cat", 4));
    assert_eq!(result.decision, Decision::NeedApproval, "{result:#?}");
    assert!(
        result
            .decision_trace
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::TaintedExecution)
    );
}

#[test]
fn native_environment_and_explicit_options_share_ordered_targets() {
    for (prefix, expected, decision) in [
        (
            "TAR_OPTIONS=--directory=/workspace/cache",
            "/workspace/cache/result.txt",
            Decision::Allow,
        ),
        (
            "TAR_OPTIONS=--directory=/outside/cache",
            "/outside/cache/result.txt",
            Decision::NeedApproval,
        ),
    ] {
        for invocation in ["tar -xf bundle.tar", "tar xf bundle.tar"] {
            let result = check(&format!("{prefix} {invocation}"), files());
            assert_eq!(result.decision, decision, "{result:#?}");
            assert!(proof(&result).complete, "{result:#?}");
            target(&result, expected);
        }
    }
    let result = check(
        "TAR_OPTIONS='--directory=cache' tar -xf bundle.tar -C sub",
        files(),
    );
    assert_eq!(result.decision, Decision::Allow, "{result:#?}");
    target(&result, "/workspace/cache/sub/result.txt");
}

#[test]
fn archive_filename_uses_entry_cwd_not_extraction_directory() {
    for command in [
        "tar -C /workspace/cache -xf bundle.tar",
        "tar -xf bundle.tar -C /outside -C /workspace/cache",
    ] {
        let result = check(command, files());
        assert_eq!(result.decision, Decision::Allow, "{result:#?}");
        assert_eq!(
            proof(&result).file.as_ref().unwrap().path,
            "/workspace/bundle.tar"
        );
        target(&result, "/workspace/cache/result.txt");
    }
}

#[test]
fn only_exported_state_and_command_prefix_enter_native_options() {
    let mut core = ShellQueryCore::new().with_filesystem_view(Arc::new(files()));
    assert_eq!(
        core.check(request("export TAR_OPTIONS=--directory=/outside/cache", 1))
            .decision,
        Decision::Allow
    );
    let mut next = request("tar -xf bundle.tar", 2);
    next.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    let result = core.check(next);
    assert_eq!(result.decision, Decision::NeedApproval, "{result:#?}");
    target(&result, "/outside/cache/result.txt");
    let result = check(
        "TAR_OPTIONS=--directory=/outside/cache; tar -xf bundle.tar",
        files(),
    );
    assert_eq!(result.decision, Decision::Allow, "{result:#?}");
    target(&result, "/workspace/result.txt");
    let result = check(
        "export TAR_OPTIONS=--directory=/outside/cache; TAR_OPTIONS=--directory=/workspace/cache tar -xf bundle.tar",
        files(),
    );
    assert_eq!(result.decision, Decision::Allow, "{result:#?}");
    target(&result, "/workspace/cache/result.txt");
}

#[test]
fn directory_entries_duplicate_members_and_empty_archives_are_complete() {
    for members in [
        vec![],
        vec![
            ("folder/", b'5', ""),
            ("folder/file", b'0', ""),
            ("folder/file", b'0', ""),
        ],
    ] {
        let expected = members.len();
        let result = check(
            "tar -xf bundle.tar",
            Files {
                bytes: archive(&members),
                ..Default::default()
            },
        );
        assert_eq!(result.decision, Decision::Allow, "{result:#?}");
        assert_eq!(proof(&result).members.len(), expected);
        assert!(proof(&result).complete);
        for (order, member) in proof(&result).members.iter().enumerate() {
            assert_eq!(member.order, order);
        }
    }
}

#[test]
fn link_special_extended_and_traversing_members_never_prove_writes() {
    for (name, kind, link) in [
        ("link", b'2', "/outside"),
        ("hard", b'1', "elsewhere"),
        ("device", b'3', ""),
        ("fifo", b'6', ""),
        ("extended", b'x', ""),
        ("global", b'g', ""),
        ("long", b'L', ""),
        ("sparse", b'S', ""),
        ("../outside", b'0', ""),
        ("a/../../outside", b'0', ""),
        ("/outside/file", b'0', ""),
    ] {
        let result = check(
            "tar -xf bundle.tar",
            Files {
                bytes: archive(&[(name, kind, link), ("after", b'0', "")]),
                ..Default::default()
            },
        );
        assert_ne!(
            result.decision,
            Decision::Allow,
            "{name}/{kind}: {result:#?}"
        );
        assert!(!proof(&result).complete);
        assert_eq!(proof(&result).members.len(), 2);
    }
}

#[test]
fn existing_links_and_file_parent_conflicts_are_not_proofs() {
    for (path, entry) in [
        (
            "/workspace/result.txt",
            FilesystemEntry::Symlink {
                target: "/outside/file".into(),
            },
        ),
        (
            "/workspace/cache",
            FilesystemEntry::Symlink {
                target: "/workspace/other".into(),
            },
        ),
    ] {
        let mut fixture = files();
        fixture.entries.insert(path.into(), entry);
        let result = check("tar -xf bundle.tar -C cache", fixture);
        // Check final-entry links without the -C as well.
        let result = if path.ends_with("result.txt") {
            let mut fixture = files();
            fixture.entries.insert(
                path.into(),
                FilesystemEntry::Symlink {
                    target: "/outside/file".into(),
                },
            );
            check("tar -xf bundle.tar", fixture)
        } else {
            result
        };
        assert_ne!(result.decision, Decision::Allow, "{result:#?}");
    }
    let result = check(
        "tar -xf bundle.tar",
        Files {
            bytes: archive(&[("a", b'0', ""), ("a/b", b'0', "")]),
            ..Default::default()
        },
    );
    assert_ne!(result.decision, Decision::Allow, "{result:#?}");
}

#[test]
fn incomplete_corrupt_and_over_budget_archives_keep_the_gap() {
    let valid = files().bytes;
    let mut corrupt = valid.clone();
    corrupt[0] ^= 1;
    let mut hidden = valid[..1024].to_vec();
    hidden.extend(archive(&[("hidden", b'0', "")]));
    for bytes in [
        valid[..valid.len() - 1].to_vec(),
        valid[..512].to_vec(),
        corrupt,
        hidden,
        vec![0x1f, 0x8b, 0x08],
        vec![0; 65_537],
        archive(&vec![
            ("many", b'0', "");
            caushell_runner::MAX_SOURCE_FILE_BYTES / 512
        ]),
    ] {
        let result = check(
            "tar -xf bundle.tar",
            Files {
                bytes,
                ..Default::default()
            },
        );
        assert_ne!(result.decision, Decision::Allow, "{result:#?}");
        assert!(!proof(&result).complete);
    }
}

#[test]
fn two_zero_blocks_end_normal_extraction() {
    let fixture = || {
        let mut view = files();
        view.bytes.extend(archive(&[("second", b'0', "")]));
        view
    };
    let result = check("tar -xf bundle.tar", fixture());
    assert_eq!(result.decision, Decision::Allow);
    assert_eq!(proof(&result).members.len(), 1);
    target(&result, "/workspace/result.txt");
    for command in ["tar --ignore-zeros -xf bundle.tar", "tar -ixf bundle.tar"] {
        assert_eq!(check(command, fixture()).decision, Decision::NeedApproval);
    }
}

#[test]
fn unavailable_changed_and_tampered_content_never_becomes_complete() {
    for status in [
        FileContentStatus::Missing,
        FileContentStatus::Changed,
        FileContentStatus::NonRegular,
        FileContentStatus::Unavailable,
    ] {
        let result = check(
            "tar -xf bundle.tar",
            Files {
                failure: Some(status),
                ..files()
            },
        );
        assert_ne!(result.decision, Decision::Allow, "{result:#?}");
        assert!(!proof(&result).complete);
    }
    let result = check(
        "tar -xf bundle.tar",
        Files {
            corrupt_hash: true,
            ..files()
        },
    );
    assert_ne!(result.decision, Decision::Allow, "{result:#?}");
}

#[test]
fn changing_source_namespace_invalidates_the_content_observation() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Changing {
        files: Files,
        changed: AtomicBool,
    }
    impl FilesystemView for Changing {
        fn entry(&self, path: &str) -> FilesystemEntry {
            if path == "/workspace/bundle.tar" && self.changed.load(Ordering::SeqCst) {
                FilesystemEntry::Symlink {
                    target: "/outside/other.tar".into(),
                }
            } else {
                self.files.entry(path)
            }
        }
        fn read_file(&self, path: &str, limit: usize) -> FileContentRead {
            let read = self.files.read_file(path, limit);
            self.changed.store(true, Ordering::SeqCst);
            read
        }
    }
    let result = ShellQueryCore::new()
        .with_filesystem_view(Arc::new(Changing {
            files: files(),
            changed: AtomicBool::new(false),
        }))
        .check(request("tar -xf bundle.tar", 1));
    assert_ne!(result.decision, Decision::Allow, "{result:#?}");
    assert!(!proof(&result).complete);
    assert!(proof(&result).errors.iter().any(|e| e.contains("changed")));
}

#[test]
fn unknown_environment_cannot_certify_archive_members() {
    let mut req = request("tar -xf bundle.tar", 1);
    req.shell_state_before.observability.variables = ShellStateKnowledge::Unknown;
    let result = ShellQueryCore::new()
        .with_filesystem_view(Arc::new(files()))
        .check(req);
    assert_ne!(result.decision, Decision::Allow, "{result:#?}");
    assert!(!proof(&result).complete);
}

#[test]
fn ordinary_extraction_checks_destinations_without_claiming_member_paths() {
    for command in [
        "cd /tmp && tar -xzf bundle.tgz src/main.rs 'src/other file.rs'",
        "tar xzf bundle.tgz -C /tmp",
        "tar --extract --gzip --file=bundle.tgz --directory=cache",
        "tar -xJf bundle.txz -C cache -C sub",
        "tar -xf bundle.tar result.txt",
        "tar -zxf bundle.tar",
        "tar -xzf bundle.tgz -C /tmp a -C /workspace b",
        "TAR_OPTIONS='-C /tmp' tar -xzf bundle.tgz",
        "tar -xzf bundle.tgz --strip-components=1",
        "tar --strip-components 2 -xzf bundle.tgz -C cache",
    ] {
        let result = check(command, files());
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
        assert!(!proof(&result).complete);
        assert!(
            result.decision_trace.path_targets.iter().any(|fact| {
                fact.operation == PathTargetOperation::Write
                    && matches!(
                        fact.lexical,
                        PathResolution::DerivedUnresolved {
                            reason: DerivedPathUnresolvedReason::UnknownArchiveMembers,
                            ..
                        }
                    )
            }),
            "{command}"
        );
    }
}

#[test]
fn ordinary_extraction_preserves_other_effects_and_path_boundaries() {
    for command in [
        "cd /outside && tar -xzf bundle.tgz",
        "tar -xzf bundle.tgz -C /outside",
        "tar -xzf bundle.tgz -C /outside a -C /workspace b",
        "TAR_OPTIONS='--directory=/outside' tar -xzf bundle.tgz",
        "TAR_OPTIONS='--directory=/outside' tar -xzf bundle.tgz --strip-components=1",
        "tar -xzf bundle.tgz --strip-components 1 src/linked/file",
        "tar -xzf bundle.tgz -C \"$unknown\"",
        "tar -xzf bundle.tgz -C cache/../..",
        "tar -xzf bundle.tgz ../outside/file",
        "tar -xzf bundle.tgz --transform=s,a,b,",
        "tar -xPzf bundle.tgz",
        "tar -xzf bundle.tgz > /outside/log",
        "tar -xzf bundle.tgz && rm stale",
        "tar -xzf bundle.tgz -C linked",
        "tar -xzf bundle.tgz linked/file",
        "ln -s /outside redirect && tar -xzf bundle.tgz -C redirect",
        "unzip bundle.zip linked/file",
        "unzip bundle.zip -d linked",
    ] {
        let mut fixture = files();
        fixture.entries.insert(
            "/workspace/linked".into(),
            FilesystemEntry::Symlink {
                target: "/outside".into(),
            },
        );
        let result = check(command, fixture);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}

#[test]
fn extraction_keeps_known_links_and_configured_write_scope() {
    let fixture = Files {
        bytes: archive(&[("tree/link", b'2', "/outside/file")]),
        ..Default::default()
    };
    let result = check("tar -xf bundle.tar tree", fixture);
    assert_eq!(result.decision, Decision::NeedApproval);
    assert!(!proof(&result).complete);

    let mut policy = PolicyConfig::default();
    policy.mutation_path_exemptions.clear();
    let result = ShellQueryCore::with_policy(policy)
        .with_filesystem_view(Arc::new(files()))
        .check(request("tar -xzf bundle.tgz -C /tmp", 1));
    assert_eq!(result.decision, Decision::NeedApproval);
}

#[test]
fn selected_extraction_checks_paths_and_observed_links_at_the_header_limit() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("caushell-tar-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut entries = vec![("wanted", b'0', ""), ("tree/link", b'2', "/outside/file")];
    entries.resize(
        caushell_runner::MAX_SOURCE_FILE_BYTES / 512,
        ("other", b'0', ""),
    );
    entries.push(("late", b'0', ""));
    std::fs::write(root.join("bundle.tar"), archive(&entries)).unwrap();

    for (args, expected) in [
        ("wanted", Decision::Allow),
        ("late", Decision::Allow),
        ("tree", Decision::NeedApproval),
        ("-C /outside late", Decision::NeedApproval),
        ("", Decision::NeedApproval),
    ] {
        let mut req = request(&format!("tar -xf bundle.tar {args}"), 1);
        req.shell_state_before.cwd = root.to_str().unwrap().into();
        req.workspace_root = Some(req.shell_state_before.cwd.clone());
        let result = ShellQueryCore::new().check(req);
        assert_eq!(result.decision, expected, "{args}: {:?}", result.reasons);
        let evidence = proof(&result);
        assert!(!evidence.complete);
        assert_eq!(
            evidence.file.as_ref().unwrap().status,
            FileContentStatus::Ranges
        );
        if args == "tree" {
            assert!(
                evidence
                    .errors
                    .iter()
                    .any(|e| e.contains("not a plain output"))
            );
        }
    }
    std::fs::remove_file(root.join("bundle.tar")).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn unsupported_options_and_unresolved_environment_remain_ask() {
    for command in [
        "tar -xf bundle.tar --strip-components=invalid",
        "tar -xf bundle.tar --transform=s,a,b,",
        "tar -Pxf bundle.tar",
        "tar -xf bundle.tar --keep-directory-symlink",
        "tar -xf bundle.tar --recursive-unlink",
        "TAR_OPTIONS=$(unknown) tar -xf bundle.tar",
        "TAR_OPTIONS='--directory=$UNKNOWN' tar -xf bundle.tar",
        "tar -xf bundle.tar > bundle.tar",
        "rm bundle.tar; tar -xf bundle.tar",
        "ln -s /outside cache; tar -xf bundle.tar -C cache",
    ] {
        let result = check(command, files());
        assert_ne!(result.decision, Decision::Allow, "{command}: {result:#?}");
    }
}

#[test]
fn strip_components_checks_the_resulting_member_paths() {
    for option in ["--strip-components=1", "--strip-components 1"] {
        let command = format!("tar -xf bundle.tar {option}");
        let fixture = || Files {
            bytes: archive(&[
                ("src/", b'5', ""),
                ("src/result.txt", b'0', ""),
                ("note", b'0', ""),
            ]),
            ..Default::default()
        };
        let result = check(&command, fixture());
        assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
        target(&result, "/workspace/result.txt");
        assert!(proof(&result).members[0].target.is_none());
        assert!(proof(&result).members[2].target.is_none());
        let mut linked = fixture();
        linked.entries.insert(
            "/workspace/result.txt".into(),
            FilesystemEntry::Symlink {
                target: "/outside/file".into(),
            },
        );
        assert_eq!(check(&command, linked).decision, Decision::NeedApproval);
    }
}

#[test]
fn compression_is_recognized_by_content_and_preserves_the_destination() {
    let fixture = || Files {
        bytes: vec![
            0xfd, b'7', b'z', b'X', b'Z', 0, 0, 4, 0xe6, 0xd6, 0xb4, 0x46, 0, 0, 0, 0, 0x1c, 0xdf,
            0x44, 0x21, 0x1f, 0xb6, 0xf3, 0x7d, 1, 0, 0, 0, 0, 4, b'Y', b'Z',
        ],
        ..Default::default()
    };
    for form in [
        "tar xf bundle.tar",
        "tar -xf bundle.tar",
        "tar -xJf bundle.tar",
    ] {
        let result = check(&format!("{form} -C cache"), fixture());
        assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
        assert!(!proof(&result).complete);
        target(&result, "/workspace/cache");
        let result = check(
            &format!("TAR_OPTIONS=--directory=/outside {form}"),
            fixture(),
        );
        assert_eq!(result.decision, Decision::NeedApproval);
    }
    let plain = Files {
        bytes: archive(&[("BZh9file", b'2', "/outside")]),
        ..Default::default()
    };
    assert_eq!(
        check("tar -xf bundle.tar", plain).decision,
        Decision::NeedApproval
    );
}

#[test]
fn extraction_uses_directory_setup_and_literal_prefix_changes() {
    for command in [
        "mkdir -p results && tar xzf src.tgz -C results",
        "mkdir -p results && tar -xzf src.tgz --directory=./results --transform 's,^src,dst,'",
        "mkdir -p one two && tar -xzf x.tgz -C one && tar -xzf y.tgz -C two",
        "cd cache && true; mkdir -p out && tar -xzf y.tgz -C out",
        "tar xzf data.tgz --xform=s/^old/new/ -C cache",
        "tar xzf data.tgz -C /tmp && mkdir -p results && tar xzf src.tgz -C results",
    ] {
        let result = check(command, files());
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
    }
    let result = check(
        "tar -xf bundle.tar --transform 's/^result/release/'",
        files(),
    );
    assert_eq!(result.decision, Decision::Allow, "{:?}", result.reasons);
    target(&result, "/workspace/release.txt");
}

#[test]
fn loop_extraction_uses_the_directory_for_each_iteration() {
    for command in [
        "for v in 2.1 2.2; do mkdir -p build$v && tar xzf pkg-$v.tgz -C build$v; done",
        r#"for v in 2.1 2.2; do mkdir -p "build$v" && tar -xzf "pkg-$v.tgz" --directory "./build$v"; done"#,
    ] {
        let result = check(command, files());
        assert_eq!(
            result.decision,
            Decision::Allow,
            "{command}: {:?}",
            result.reasons
        );
        for path in ["/workspace/build2.1", "/workspace/build2.2"] {
            assert!(
                result.decision_trace.path_targets.iter().any(|t| {
                    t.slot_name == "archive_destination"
                        && t.lexical.concrete_path() == Some(path)
                        && t.namespace_proofs.iter().any(|p| p.same_iteration_success)
                }),
                "{path}"
            );
        }
    }
}

#[test]
fn extraction_preserves_other_namespace_changes() {
    for command in [
        "tar xzf src.tgz --transform 's/^src/..\\//'",
        "tar -xf bundle.tar --transform 's,^result,../data,'",
        "tar -xzf data.tgz -C /outside --transform 's/^old/new/'",
        "for d in dest /outside; do tar -xzf a.tgz -C $d; done",
        "for d in dest linked; do mkdir -p $d && tar -xzf a.tgz -C $d; done",
        "mkdir -p out && ln -s /outside out/link && tar -xzf a.tgz -C out/link",
        "tar -xzf first.tgz -C cache && mkdir -p cache/nested && tar -xzf next.tgz -C cache/nested",
    ] {
        let mut fixture = files();
        fixture.entries.insert(
            "/workspace/linked".into(),
            FilesystemEntry::Symlink {
                target: "/outside".into(),
            },
        );
        let result = check(command, fixture);
        assert_eq!(
            result.decision,
            Decision::NeedApproval,
            "{command}: {:?}",
            result.reasons
        );
    }
}
