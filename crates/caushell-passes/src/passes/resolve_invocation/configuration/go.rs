use std::collections::BTreeSet;

use caushell_profile::{
    ArgumentBindingSource, CommandProfile, DirectoryFileSelection, Effect, EffectKind, ExecutionEnvironment,
    InvocationRuntimeContext, ResolveInvocationArtifactResult, argument_structure, bind_invocation,
    mark_configuration_pending, project_invocation, root_option_ownership, select_invocation,
};
use caushell_types::PathNamespaceEffect;

use super::{
    ExpandedFrontierEntry, append_write_path, decoded_task_arguments, program_command_index,
};
use crate::passes::resolve_tool_configuration::runtime_token;

pub(super) fn resolve(profile: &CommandProfile, entry: &mut ExpandedFrontierEntry) {
    if profile.primary_name() == "gofmt" {
        resolve_formatting(profile, entry);
        return;
    }
    let index = program_command_index(entry);
    let command = &entry.parsed_scope.commands[index];
    let environment = ExecutionEnvironment::for_command(&entry.bindings, command);
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    let test = resolved.bound.subcommand_path == ["test"];
    if !test && resolved.bound.subcommand_path != ["build"] {
        return;
    }

    if let Ok(Some(flags)) = environment.scalar("GOFLAGS")
        && let Some(flags) = goflags_words(flags)
    {
        // CLI values override Go's single-valued defaults, including spelling aliases.
        let mut occupied: BTreeSet<_> = resolved
            .bound
            .owned_option_flags
            .iter()
            .filter_map(|owned| match owned {
                ArgumentBindingSource::FollowingFlag { flag_name, .. } => {
                    Some(go_flag_name(flag_name.as_str()))
                }
                _ => None,
            })
            .collect();
        let selected: Vec<_> = flags
            .into_iter()
            .rev()
            .filter(|flag| {
                let name = go_flag_name(flag);
                let supported = matches!(name, "o" | "toolexec")
                    || (test
                        && matches!(
                            name,
                            "c" | "coverprofile"
                                | "outputdir"
                                | "blockprofile"
                                | "cpuprofile"
                                | "memprofile"
                                | "mutexprofile"
                                | "trace"
                                | "exec"
                        ));
                supported && occupied.insert(name)
            })
            .collect();
        let mut input = command.clone();
        input.tokens = selected
            .into_iter()
            .rev()
            .map(|flag| runtime_token(flag, &command.span))
            .collect();
        let defaults = project_invocation(&input, InvocationRuntimeContext::default());
        let mut combined = resolved.materialized_projection.invocation.clone();
        combined.args.splice(1..1, defaults.args);
        if combined.args.len() != resolved.materialized_projection.invocation.args.len()
            && let Ok(selection) = select_invocation(profile, &combined)
        {
            let mut rebound = bind_invocation(profile, &combined, &selection);
            rebound.retain_native_lookup_from(&resolved.bound);
            resolved.bound = rebound;
            resolved.materialized_projection.invocation = combined;
        }
    }

    if !test {
        return;
    }

    let arguments = &resolved.materialized_projection.invocation.args;
    let compile_only = resolved
        .bound
        .owned_option_flags
        .iter()
        .rev()
        .find_map(|owner| {
            let ArgumentBindingSource::FollowingFlag {
                flag_name,
                flag_span,
            } = owner
            else {
                return None;
            };
            if !matches!(flag_name.as_str(), "-c" | "--c") {
                return None;
            }
            arguments
                .iter()
                .rev()
                .filter(|arg| arg.span == *flag_span)
                .find_map(|arg| {
                    let structure = argument_structure(arg);
                    let value = structure.exact_value()?;
                    let option = value
                        .strip_prefix("--")
                        .or_else(|| value.strip_prefix('-'))?;
                    match option {
                        "c" | "c=true" | "c=True" | "c=TRUE" | "c=1" | "c=t" | "c=T" => Some(true),
                        _ if option.starts_with("c=") => Some(false),
                        _ => None,
                    }
                })
        })
        .unwrap_or(false);
    let profiling = [
        "block_profile",
        "cpu_profile",
        "memory_profile",
        "mutex_profile",
        "trace_output",
    ]
    .into_iter()
    .any(|slot| {
        decoded_task_arguments(&resolved.bound, slot)
            .is_some_and(|values| values.last().is_some_and(|value| !value.is_empty()))
    });
    if (!compile_only && !profiling)
        || resolved
            .bound
            .applied_modifiers
            .iter()
            .any(|id| id.as_str() == "test_binary")
    {
        return;
    }

    if let Some(packages) = decoded_task_arguments(&resolved.bound, "packages") {
        for package in packages {
            if let Some(name) = package_binary_stem(&package) {
                append_write_path(
                    &mut resolved.bound,
                    Some(format!("{name}.test")),
                    Some(PathNamespaceEffect::RegularFileWrite),
                );
            }
        }
    }
}

fn resolve_formatting(profile: &CommandProfile, entry: &mut ExpandedFrontierEntry) {
    let ResolveInvocationArtifactResult::Resolved(resolved) = &mut entry.result else {
        return;
    };
    if resolved.bound.form_id.as_str() != "file_arguments" {
        return;
    }
    let invocation = &resolved.materialized_projection.invocation;
    let Some(options) = root_option_ownership(profile, invocation) else {
        return;
    };
    let Some((index, _)) = options.flags.iter().rev().find(|(_, flag)| {
        matches!(flag.as_str(), "-w" | "--w")
    }) else {
        return;
    };
    let argument = argument_structure(&invocation.args[*index]);
    match argument.exact_value().map(|word| word.split_once('=').map(|(_, v)| v)) {
        Some(None | Some("1" | "t" | "T" | "true" | "TRUE" | "True")) => {
            let mut effect = Effect::new(EffectKind::WritePath).for_slot("inputs");
            effect.namespace_effect = Some(PathNamespaceEffect::FileOrDirectoryTreeWrite);
            effect.directory_file_selection = Some(DirectoryFileSelection::Enumerated {
                suffix: ".go".into(),
                include_hidden: false,
            });
            resolved.bound.effects.push(effect);
        }
        Some(Some(_)) => {}
        None => mark_configuration_pending(&mut resolved.bound, "gofmt write option is unresolved"),
    }
}

fn package_binary_stem(package: &str) -> Option<&str> {
    if package.contains("...")
        || package.ends_with(".go")
        || package.starts_with('/')
        || matches!(package, "all" | "std" | "cmd")
    {
        return None;
    }
    let package = package.trim_end_matches('/');
    let (parent, last) = package.rsplit_once('/').unwrap_or(("", package));
    if last.is_empty() || matches!(last, "." | "..") {
        return None;
    }
    if last
        .strip_prefix('v')
        .is_some_and(|version| version.parse::<u32>().is_ok_and(|version| version >= 2))
    {
        return parent
            .rsplit('/')
            .next()
            .filter(|part| !matches!(*part, "" | "." | ".."));
    }
    Some(last)
}

fn go_flag_name(flag: &str) -> &str {
    let name = flag
        .trim_start_matches('-')
        .split_once('=')
        .map_or_else(|| flag.trim_start_matches('-'), |(name, _)| name);
    name.strip_prefix("test.").unwrap_or(name)
}

fn goflags_words(mut text: &str) -> Option<Vec<&str>> {
    let separator = |c| matches!(c, ' ' | '\t' | '\r' | '\n');
    let mut flags = Vec::new();
    loop {
        text = text.trim_start_matches(separator);
        if text.is_empty() {
            return Some(flags);
        }
        let (word, rest) = match text.as_bytes().first()? {
            b'\'' | b'"' => text[1..].split_once(text.as_bytes()[0] as char)?,
            _ => text.split_at(text.find(separator).unwrap_or(text.len())),
        };
        let name = word.trim_start_matches('-').split('=').next()?;
        if !word.starts_with('-') || name.is_empty() || name == "args" {
            return None;
        }
        flags.push(word);
        text = rest;
    }
}
