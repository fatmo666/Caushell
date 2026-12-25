use std::sync::Arc;

use caushell_profile::{
    ArchiveExtraction, ArchiveInvocation, ArchiveOutput, DerivedPathSource, EffectKind,
    EffectTarget, ProfileRegistry, ResolveInvocationArtifactResult, gnu_tar_extractions,
};
use caushell_runner::{
    FileContentRead, MAX_SOURCE_FILE_BYTES, RunnerContext, SessionTransformPass, SessionView,
};
use caushell_types::{
    ArchiveMembersEvidence, DerivedPathRule, Evidence, EvidenceKind, FileContentSource,
    FileContentStatus, FilesystemEntry, PathResolution, PathTargetAccess, RuleId,
    SemanticResolution,
};

use super::discover_tool_config_inputs::possible_writes;
use super::resolve_tool_configuration::known_content;
use crate::path::archive::{TarContents, tar_contents};
use crate::path::namespace::NamespaceResolver;
use crate::support::{
    ExecutionResolveRecordRef, StaticFileContent, graph_backed_execution_resolve_records, unzip,
};

pub struct ResolveArchiveMembersPass {
    registry: Arc<ProfileRegistry>,
}

impl ResolveArchiveMembersPass {
    pub fn new(registry: impl Into<Arc<ProfileRegistry>>) -> Self {
        Self {
            registry: registry.into(),
        }
    }
}

impl SessionTransformPass for ResolveArchiveMembersPass {
    fn name(&self) -> &'static str {
        "resolve_archive_members"
    }

    fn run(&self, session: SessionView<'_>, ctx: &mut RunnerContext) {
        let records = graph_backed_execution_resolve_records(ctx);
        let mut updates = Vec::new();
        let mut remaining = 16usize;
        for &record in &records {
            let ResolveInvocationArtifactResult::Resolved(resolved) = record.result() else {
                continue;
            };
            let is_tar = resolved.bound.archive_extraction == Some(ArchiveExtraction::GnuTar);
            if !is_tar && unzip::ordinary_extraction(record.result()).is_none() {
                continue;
            }
            for (index, effect) in resolved.bound.effects.iter().enumerate() {
                let EffectTarget::DerivedPath(target) = &effect.target else {
                    continue;
                };
                if effect.kind != EffectKind::WritePath
                    || target.rule != DerivedPathRule::ArchiveMembers
                {
                    continue;
                }
                let DerivedPathSource::Slot(slot) = &target.source else {
                    continue;
                };
                // Empty alternative source slots have no applicable effect.
                if !resolved
                    .bound
                    .bound_parameters
                    .iter()
                    .any(|p| &p.name == slot && p.semantic_values().next().is_some())
                {
                    continue;
                }
                let mut evidence = ArchiveMembersEvidence {
                    node_id: record.source_node_id().0.clone(),
                    effect_index: index,
                    complete: false,
                    file: None,
                    namespace_observations: Vec::new(),
                    members: Vec::new(),
                    errors: Vec::new(),
                };
                let result = if !is_tar {
                    let cwd = ctx
                        .execution_cwd_for_node(record.source_node_id())
                        .and_then(caushell_runner::EffectiveCwd::as_known)
                        .filter(|_| !record.static_input_cwd_unproven());
                    unzip::destinations(&resolved.bound, cwd).map(ArchiveOutput::Destinations)
                } else if remaining == 0 {
                    Err("archive observation budget exceeded".into())
                } else {
                    remaining -= 1;
                    prove(
                        session,
                        ctx,
                        &self.registry,
                        record,
                        &records,
                        &mut evidence,
                    )
                };
                let output = match result {
                    Ok(output) => {
                        evidence.complete = matches!(output, ArchiveOutput::Members(_));
                        Some(output)
                    }
                    Err(error) => {
                        evidence.errors.push(error);
                        None
                    }
                };
                updates.push((record.source_node_id().clone(), index, output, evidence));
            }
        }
        for (node, index, output, evidence) in updates {
            if let Some(output) = output
                && let Some(ResolveInvocationArtifactResult::Resolved(resolved)) =
                    ctx.execution_result_mut(&node)
            {
                resolved.bound.archive_outputs.insert(index, output);
            }
            ctx.add_evidence(Evidence {
                rule_id: RuleId::SelectionError,
                summary: if evidence.complete {
                    "archive member targets proved"
                } else {
                    "archive member targets incomplete"
                }
                .into(),
                kind: EvidenceKind::ArchiveMembers(evidence),
            });
        }
    }
}

pub(super) enum TarPlan<'a> {
    Destinations(Vec<String>),
    Inspect(ArchiveInvocation, &'a str),
}

pub(super) fn tar_plan<'a>(
    record: ExecutionResolveRecordRef<'a>,
    fallback: &'a str,
) -> Result<TarPlan<'a>, String> {
    let ResolveInvocationArtifactResult::Resolved(resolved) = record.result() else {
        return Err("archive invocation is incomplete".into());
    };
    if resolved.bound.archive_extraction != Some(ArchiveExtraction::GnuTar)
        || resolved.bound.operation_semantics_unresolved
        || !resolved.bound.residuals.is_empty()
        || resolved.materialized_projection.shell_expansion_unresolved
        || record.static_input_cwd_unproven()
    {
        return Err("archive invocation is incomplete".into());
    }
    let mut variants = gnu_tar_extractions(resolved, record.bindings())?;
    let cases = record.cwd_options(fallback);
    if variants.iter().all(|v| v.compressed) {
        let mut paths = std::collections::BTreeSet::new();
        for cwd in cases {
            let cwd = cwd.ok_or("archive input directory is unresolved")?;
            for invocation in &variants {
                paths.extend(extraction_destinations(invocation, cwd)?);
            }
        }
        if !paths.is_empty() {
            return Ok(TarPlan::Destinations(paths.into_iter().collect()));
        }
    } else if let [Some(cwd)] = cases.as_slice()
        && variants.len() == 1
    {
        return Ok(TarPlan::Inspect(variants.remove(0), cwd));
    }
    Err("archive input is unresolved".into())
}

fn prove(
    session: SessionView<'_>,
    ctx: &RunnerContext,
    registry: &ProfileRegistry,
    record: ExecutionResolveRecordRef<'_>,
    records: &[ExecutionResolveRecordRef<'_>],
    evidence: &mut ArchiveMembersEvidence,
) -> Result<ArchiveOutput, String> {
    let (invocation, cwd) = match tar_plan(record, &ctx.request().shell_state_before.cwd)? {
        TarPlan::Destinations(paths) => return Ok(ArchiveOutput::Destinations(paths)),
        TarPlan::Inspect(invocation, cwd) => (invocation, cwd),
    };
    let archive = spelling(cwd, &invocation.archive);
    let view = ctx.filesystem_view();
    let mut namespace = NamespaceResolver::new(view.clone());
    let (source_resolution, source_observations) =
        namespace.resolve(&archive, PathTargetAccess::Follow);
    evidence
        .namespace_observations
        .extend(source_observations.clone());
    let source = concrete(&source_resolution).ok_or("archive source namespace is unresolved")?;
    let others = records
        .iter()
        .filter(|other| other.source_node_id() != record.source_node_id())
        .copied()
        .collect::<Vec<_>>();
    let writes = possible_writes(ctx, &others, &mut namespace);
    if touches(&writes, &archive)
        || touches(&writes, source)
        || record.parsed_scope().redirections.iter().any(|r| {
            r.operator
                .as_deref()
                .is_some_and(crate::support::is_file_write_redirection_operator)
        })
    {
        return Err("archive content or namespace may change within this action".into());
    }
    let mut contents = None;
    let mut inspect = |file: &mut caushell_runner::FileRanges<'_>| {
        contents = Some(tar_contents(file));
    };
    let observation = match known_content(session, ctx, registry, record, records, &[source]) {
        StaticFileContent::Known(content) => {
            let read = FileContentRead::complete(
                FileContentSource::Graph,
                source,
                MAX_SOURCE_FILE_BYTES,
                None,
                content.into_bytes(),
            );
            read.inspect_ranges(source, MAX_SOURCE_FILE_BYTES, &mut inspect);
            read.observation
        }
        StaticFileContent::Unknown => {
            return Err("archive content has unresolved prior writes".into());
        }
        StaticFileContent::Unobserved => {
            view.inspect_file_ranges(source, MAX_SOURCE_FILE_BYTES, &mut inspect)
        }
    };
    evidence.file = Some(observation.clone());
    if !invocation.member_filters.is_empty()
        && matches!(
            observation.status,
            FileContentStatus::TooLarge
                | FileContentStatus::Missing
                | FileContentStatus::Unavailable
        )
    {
        return extraction_destinations(&invocation, cwd).map(ArchiveOutput::Destinations);
    }
    if !matches!(
        observation.status,
        FileContentStatus::Complete | FileContentStatus::Ranges
    ) {
        return Err("archive content observation is incomplete".into());
    }
    if observation.status == FileContentStatus::Complete
        && observation
            .identity
            .as_ref()
            .is_some_and(|id| id.size != observation.bytes_observed as u64)
    {
        return Err("archive content identity disagrees with its bytes".into());
    }
    let mut fresh = NamespaceResolver::new(view.clone());
    let (after, observed) = fresh.resolve(&archive, PathTargetAccess::Follow);
    if after != source_resolution || observed != source_observations {
        return Err("archive namespace changed during observation".into());
    }
    evidence.members = match contents.ok_or("archive content observation is incomplete")?? {
        TarContents::Compressed => {
            return extraction_destinations(&invocation, cwd).map(ArchiveOutput::Destinations);
        }
        TarContents::HeaderLimit(_) if invocation.member_filters.is_empty() => {
            return Err("file range observation budget exceeded".into());
        }
        TarContents::Members(members) | TarContents::HeaderLimit(members) => members,
    };
    if !invocation.member_filters.is_empty() {
        for member in &evidence.members {
            let selected = invocation.member_filters.iter().any(|(_, filter)| {
                let name = member.name.trim_start_matches("./");
                let filter = filter.trim_start_matches("./").trim_end_matches('/');
                name == filter
                    || name
                        .strip_prefix(filter)
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if selected && !ordinary_member(member) {
                return Err(format!(
                    "archive member {} is not a plain output",
                    member.order
                ));
            }
        }
        return extraction_destinations(&invocation, cwd).map(ArchiveOutput::Destinations);
    }
    let mut directory = cwd.to_string();
    for operand in &invocation.directories {
        directory = spelling(&directory, operand);
        let (resolution, observations) = namespace.resolve(&directory, PathTargetAccess::Follow);
        let linked = observations
            .iter()
            .any(|o| matches!(o.entry, FilesystemEntry::Symlink { .. }));
        evidence.namespace_observations.extend(observations);
        directory = concrete(&resolution)
            .filter(|_| !linked)
            .ok_or("archive extraction directory is unresolved or linked")?
            .into();
    }
    let mut paths = Vec::new();
    let mut prior_files = Vec::<String>::new();
    for member in &mut evidence.members {
        if !ordinary_member(member) {
            return Err(format!(
                "archive member {} is not a plain output",
                member.order
            ));
        }
        let Some(name) = invocation.output_name(&member.name) else {
            continue;
        };
        let target = spelling(&directory, &name);
        let (resolution, observations) = namespace.resolve(&target, PathTargetAccess::Follow);
        let linked = observations
            .iter()
            .any(|o| matches!(o.entry, FilesystemEntry::Symlink { .. }));
        evidence.namespace_observations.extend(observations);
        let target = concrete(&resolution)
            .filter(|_| !linked)
            .ok_or("archive target namespace is unresolved or linked")?
            .to_owned();
        if touches(&writes, &target)
            || overlaps(&target, source)
            || prior_files
                .iter()
                .any(|path| target != *path && caushell_query::path_is_within_root(&target, path))
        {
            return Err("archive member overlaps an input or a changing namespace".into());
        }
        if member.typeflag != b'5' {
            prior_files.push(target.clone());
        }
        member.target = Some(target.clone());
        paths.push(target);
    }
    Ok(ArchiveOutput::Members(paths))
}

fn ordinary_member(member: &caushell_types::ArchiveMemberEvidence) -> bool {
    matches!(member.typeflag, 0 | b'0' | b'5')
        && member.link_name.is_empty()
        && (member.typeflag != b'5' || member.size == 0)
        && !member.name.starts_with('/')
        && !member.name.is_empty()
        && !member.name.split('/').any(|c| c == "..")
}

fn extraction_destinations(
    invocation: &ArchiveInvocation,
    cwd: &str,
) -> Result<Vec<String>, String> {
    let mut destinations = Vec::new();
    let mut directory = cwd.to_owned();
    let mut applied = 0;
    for (at, member) in &invocation.member_filters {
        if destinations.is_empty() || *at != applied {
            for operand in &invocation.directories[applied..*at] {
                directory = spelling(&directory, operand);
            }
            applied = *at;
            destinations.push(directory.clone());
        }
        if member.starts_with('/') || member.split('/').any(|c| c == "..") {
            return Err("archive member selection is absolute or traversing".into());
        }
        if let Some(name) = invocation.output_name(member) {
            destinations.push(spelling(&directory, &name));
        }
    }
    if destinations.is_empty() {
        for operand in &invocation.directories {
            directory = spelling(&directory, operand);
        }
        destinations.push(directory);
    }
    Ok(destinations)
}

fn spelling(base: &str, value: &str) -> String {
    if value.starts_with('/') {
        value.into()
    } else {
        format!("{}/{value}", base.trim_end_matches('/'))
    }
}

fn concrete(value: &SemanticResolution<PathResolution>) -> Option<&str> {
    match value {
        SemanticResolution::Resolved { value } => value.concrete_path(),
        _ => None,
    }
}

fn overlaps(left: &str, right: &str) -> bool {
    caushell_query::path_is_within_root(left, right)
        || caushell_query::path_is_within_root(right, left)
}

fn touches(writes: &std::collections::BTreeSet<Option<String>>, path: &str) -> bool {
    writes.contains(&None) || writes.iter().flatten().any(|write| overlaps(write, path))
}
