use std::path::{Component, Path};

use caushell_profile::{ExecutionEnvironment, ImplicitConfigSource};
use caushell_runner::{ExecutionAccountHome, RunnerContext};
use caushell_types::{
    DEFAULT_TEMPORARY_PATH_ROOTS, Evidence, EvidenceKind, FilesystemEntry, FilesystemObservation,
    PathResolution, PathTargetAccess, RuleId, SemanticResolution, ShellEnvironmentSnapshot,
    ShellEnvironmentValue, ShellStateKnowledge, ToolConfigInputEvidence, ToolConfigInputStatus,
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

/// Resolve the first selected default directory. A present directory selector
/// stays selected even when its configuration directory does not exist.
pub(super) fn observe_stock_initialization(
    ctx: &RunnerContext,
    environment: &ExecutionEnvironment,
    sources: &[ImplicitConfigSource],
    node_id: &str,
    command: &str,
    input_id: &str,
) -> Option<ToolConfigInputEvidence> {
    let view = ctx.filesystem_view();
    let account_home = || match view.execution_account_home() {
        ExecutionAccountHome::Present(home) => Some(home),
        _ => None,
    };
    let (index, source, home, suffix) = match sources {
        [ImplicitConfigSource::AccountHome { suffix }] => {
            (0, "account_home".into(), account_home()?, suffix)
        }
        [
            ImplicitConfigSource::EnvironmentDirectory { name, suffix, .. },
            ImplicitConfigSource::AccountHome { suffix: fallback },
        ] => {
            let state = &ctx.request().shell_state_before;
            let observed = state.environment.iter().find(|entry| entry.name == *name)
                .cloned()
                .or_else(|| {
                    (state.observability.variables != ShellStateKnowledge::Unknown
                        && state.exported_variable(name).is_none()).then(|| ShellEnvironmentSnapshot {
                            name: name.clone(),
                            value: ShellEnvironmentValue::Absent,
                        })
                })?;
            if environment.observation(name) != observed {
                return None;
            }
            match environment.scalar(name).ok()? {
                Some(home) => (0, format!("execution_environment:{name}"), home.into(), suffix),
                None => (1, "account_home".into(), account_home()?, fallback),
            }
        }
        _ => return None,
    };
    if ctx.request().home.as_deref() != Some(home.as_str()) || !clean_absolute(&home) {
        return None;
    }
    let spelling = Path::new(&home).join(suffix);
    let spelling = spelling.to_str()?;
    let mut namespace = NamespaceResolver::new(view);
    let location = ConfigurationBoundary::new(ctx, &mut namespace)?
        .resolve(&mut namespace, spelling)?;
    if location.writable
        || location.resolved != spelling
        || !location.observations.iter().any(|o| {
            o.path == home
                && matches!(o.entry, FilesystemEntry::Directory | FilesystemEntry::Missing)
        })
        || !location.observations.iter().any(|o| {
            o.path == spelling && o.entry == FilesystemEntry::Missing
        })
        || location.observations.iter().any(|o| {
            Path::new(spelling).starts_with(&o.path)
                && matches!(o.entry, FilesystemEntry::Symlink { .. })
        })
    {
        return None;
    }
    Some(ToolConfigInputEvidence {
        node_id: node_id.into(),
        command: command.into(),
        input_id: input_id.into(),
        source_index: index,
        source,
        path: Some(spelling.into()),
        resolved_path: Some(location.resolved),
        status: ToolConfigInputStatus::ProtectedLocation,
        observations: location.observations,
        detail: "stock initialization at a protected, observed missing default directory".into(),
    })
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
