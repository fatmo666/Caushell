use std::path::Path;

use caushell_profile::{
    CommandProfile, DirectoryFileSelection, EffectTarget, ExecutionEnvironment, ProfileRegistry,
    ResolveInvocationArtifactResult, mark_configuration_pending, root_option_ownership,
};
use caushell_runner::{EffectiveCwd, ExecutionUnitResolveRecord, RunnerContext, SessionView};
use caushell_types::{CheckRequest, FilesystemEntry};

use super::{
    ExpandedFrontierEntry, NamespaceResolver, ProgramSourceContext, StaticFileContent,
    decoded_task_arguments, existing_path, program_command_index, program_source_observations,
    source_visible_file_content,
};

const PROCESSOR_SERVICE: &str = "META-INF/services/javax.annotation.processing.Processor";
const PLUGIN_SERVICE: &str = "META-INF/services/com.sun.source.util.Plugin";

pub(super) fn resolve(
    profile: &CommandProfile,
    registry: &ProfileRegistry,
    session: SessionView<'_>,
    request: &CheckRequest,
    entry: &mut ExpandedFrontierEntry,
    context: &ProgramSourceContext,
    records: &[ExecutionUnitResolveRecord],
    ctx: &RunnerContext,
) {
    let index = program_command_index(entry);
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let prints_types = match resolved.bound.form_id.as_str() {
        "print_types" => true,
        "compile" => false,
        _ => return,
    };
    for effect in &mut resolved.bound.effects {
        if matches!(&effect.target, EffectTarget::ConfiguredPath(path)
            if path.sources.iter().any(|source| source.slot.as_str() == "class_directory"))
        {
            effect.directory_file_selection = Some(DirectoryFileSelection::Generated {
                extension: "class".into(),
            });
        }
    }

    let processing_mode = root_option_ownership(
        profile,
        &resolved.materialized_projection.invocation,
    )
    .and_then(|options| {
        options
            .flags
            .into_iter()
            .rev()
            .map(|(_, flag)| flag)
            .find(|flag| matches!(flag.as_str(), "-proc:none" | "-proc:only" | "-proc:full"))
    });
    if processing_mode
        .as_ref()
        .is_some_and(|flag| flag.as_str() == "-proc:none")
    {
        return;
    }
    let explicit_processor_options = resolved.bound.applied_modifiers.iter()
        .any(|id| id.as_str() == "processors");
    let explicit_processors = processing_mode.is_some() || explicit_processor_options;
    let (search_is_class_path, service_file) = if prints_types {
        (!explicit_processor_options, PLUGIN_SERVICE)
    } else {
        (!explicit_processors, PROCESSOR_SERVICE)
    };
    let parsed = &entry.parsed_scope;
    let environment = ExecutionEnvironment::for_command(&entry.bindings, &parsed.commands[index]);
    let class_path = match decoded_task_arguments(&resolved.bound, "class_path") {
        Some(paths) if !paths.is_empty() => paths.last().cloned(),
        Some(_) => environment
            .scalar("CLASSPATH")
            .ok()
            .map(|path| path.unwrap_or(".").to_owned()),
        None => None,
    };
    let service_absent = search_is_class_path
        && class_path.as_deref().is_some_and(|paths| {
            let observations = program_source_observations(registry, request, entry, records);
            let (_, cwds) = crate::passes::compute_effective_cwd::source_scope_execution_cwds(
                parsed,
                request,
                &context.entry_cwd,
                &observations,
            );
            let Some(EffectiveCwd::Known(cwd)) = cwds.get(index) else {
                return false;
            };
            let view = ctx.filesystem_view();
            let mut namespace = NamespaceResolver::new(view.clone());
            paths.split(':').all(|path| {
                if path.contains('*') {
                    return false;
                }
                let directory = Path::new(cwd).join(path);
                let Some(spelling) = directory.to_str() else {
                    return false;
                };
                let Ok(Some(resolved)) = existing_path(&mut namespace, spelling) else {
                    return false;
                };
                if view.entry(&resolved) != FilesystemEntry::Directory {
                    return false;
                }
                let service = Path::new(&resolved).join(service_file);
                let Some(service) = service.to_str() else {
                    return false;
                };
                matches!(existing_path(&mut namespace, service), Ok(None))
                    && ((index == 0 && context.source_scopes.is_empty())
                        || matches!(
                            source_visible_file_content(
                                registry,
                                session,
                                request,
                                parsed,
                                index,
                                &[service],
                                &observations,
                                &cwds,
                                &context.source_scopes,
                                Some(StaticFileContent::Unobserved),
                                None,
                                Some(&view),
                            ),
                            StaticFileContent::Unobserved
                        ))
            })
        });
    if !service_absent && let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result
    {
        let reason = if prints_types {
            "javac compiler plugin discovery is unresolved for its effective search path"
        } else if explicit_processors {
            "javac is configured to run annotation processors"
        } else {
            "javac annotation processor discovery is unresolved for its effective class path"
        };
        mark_configuration_pending(&mut resolved.bound, reason);
    }
}
