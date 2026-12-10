use std::path::{Component, Path};

use caushell_runner::RunnerContext;
use caushell_types::{
    DEFAULT_TEMPORARY_PATH_ROOTS, Evidence, EvidenceKind, FilesystemObservation,
    PathResolution, PathTargetAccess, RuleId, SemanticResolution, ToolConfigInputEvidence,
    ToolConfigInputStatus,
};

use crate::path::namespace::NamespaceResolver;
struct ConfigurationBoundary {
    roots: Vec<String>,
    observations: Vec<FilesystemObservation>,
}

struct ConfigurationLocation {
    resolved: String,
    observations: Vec<FilesystemObservation>,
    writable: bool,
}

impl ConfigurationBoundary {
    fn new(ctx: &RunnerContext, namespace: &mut NamespaceResolver) -> Option<Self> {
        let workspace = ctx.request().workspace_root.as_deref()?;
        if !clean_absolute(workspace) {
            return None;
        }
        let writable = std::iter::once(workspace)
            .chain(DEFAULT_TEMPORARY_PATH_ROOTS.iter().copied())
            .chain(
                ctx.policy()
                    .mutation_path_exemptions
                    .iter()
                    .map(|entry| entry.root.as_str()),
            );
        let mut roots = Vec::new();
        let mut observations = Vec::new();
        for root in writable {
            let (SemanticResolution::Resolved { value }, observed) =
                namespace.resolve(root, PathTargetAccess::Follow)
            else {
                return None;
            };
            roots.extend([root.to_owned(), value.concrete_path()?.to_owned()]);
            observations.extend(observed);
        }
        Some(Self {
            roots,
            observations,
        })
    }

    fn resolve(
        &self,
        namespace: &mut NamespaceResolver,
        spelling: &str,
    ) -> Option<ConfigurationLocation> {
        let (SemanticResolution::Resolved { value }, mut observations) =
            namespace.resolve(spelling, PathTargetAccess::Follow)
        else {
            return None;
        };
        let resolved = value.concrete_path()?;
        let writable = self.roots.iter().any(|root| {
            Path::new(spelling).starts_with(root)
                || Path::new(resolved).starts_with(root)
                || observations
                    .iter()
                    .any(|entry| Path::new(&entry.path).starts_with(root))
        });
        observations.extend(self.observations.iter().cloned());
        observations.sort_by(|a, b| a.path.cmp(&b.path));
        observations.dedup();
        Some(ConfigurationLocation {
            resolved: resolved.into(),
            observations,
            writable,
        })
    }
}

/// Record the boundary for every reached native configuration file. A
/// protected location does not settle unresolved selection or include chains.
pub(super) fn record_native_config_locations(
    ctx: &mut RunnerContext,
    node_id: &str,
    command: &str,
    sources: Vec<(String, PathResolution)>,
) {
    if sources.is_empty() {
        return;
    }
    let mut namespace = NamespaceResolver::new(ctx.filesystem_view());
    let boundary = ConfigurationBoundary::new(ctx, &mut namespace);
    for (source_index, (source, path)) in sources.into_iter().enumerate() {
        let location = path.concrete_path().and_then(|spelling| {
            boundary
                .as_ref()?
                .resolve(&mut namespace, spelling)
        });
        let (status, resolved_path, observations, detail) = match location {
            Some(location) => (
                if location.writable {
                    ToolConfigInputStatus::WritableLocation
                } else {
                    ToolConfigInputStatus::ProtectedLocation
                },
                Some(location.resolved),
                location.observations,
                "native configuration file location classified",
            ),
            None => (
                ToolConfigInputStatus::UnresolvedLocation,
                None,
                Vec::new(),
                "native configuration file location unresolved",
            ),
        };
        ctx.add_evidence(Evidence {
            rule_id: RuleId::SelectionError,
            summary: detail.into(),
            kind: EvidenceKind::ToolConfigInput(ToolConfigInputEvidence {
                node_id: node_id.into(),
                command: command.into(),
                input_id: "native_configuration".into(),
                source_index,
                source,
                path: path.concrete_path().map(str::to_owned),
                resolved_path,
                status,
                observations,
                detail: detail.into(),
            }),
        });
    }
}

fn clean_absolute(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('\0')
        && !Path::new(path)
            .components()
            .any(|part| part == Component::ParentDir)
}
