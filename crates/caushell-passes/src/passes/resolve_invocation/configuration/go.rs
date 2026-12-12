use std::collections::BTreeSet;

use caushell_profile::{
    ArgumentBindingSource, BoundInvocation, CommandProfile, DirectoryFileSelection, Effect, EffectKind,
    ExecutionEnvironment, InvocationRuntimeContext, ProjectedInvocation, ResolveInvocationArtifactResult,
    argument_structure, bind_invocation, mark_configuration_pending, project_invocation,
    root_option_ownership, select_invocation,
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
    let vet = resolved.bound.subcommand_path == ["vet"];
    if !test && !vet && resolved.bound.subcommand_path != ["build"] {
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
                let supported = name == "toolexec"
                    || (!vet && name == "o")
                    || (vet && matches!(name, "vettool" | "fix" | "diff" | "json" | "n"))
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
        if combined.args.len() != resolved.materialized_projection.invocation.args.len() {
            match select_invocation(profile, &combined) {
                Ok(selection) => {
                    let mut rebound = bind_invocation(profile, &combined, &selection);
                    rebound.retain_native_lookup_from(&resolved.bound);
                    resolved.bound = rebound;
                    resolved.materialized_projection.invocation = combined;
                }
                Err(_) if vet => caushell_profile::mark_configuration_pending(
                    &mut resolved.bound,
                    "go vet uses an unsupported configured option",
                ),
                Err(_) => {}
            }
        }
    }

    let invocation = &resolved.materialized_projection.invocation;
    if vet {
        let option = |name| go_boolean_option(&resolved.bound, invocation, name);
        match (option("fix"), option("diff"), option("json"), option("n")) {
            (Some(false), _, _, _) | (_, Some(true), _, _) | (_, _, Some(true), _)
            | (_, _, _, Some(true)) => {}
            (Some(true), Some(false), Some(false), Some(false)) => {
                mark_configuration_pending(&mut resolved.bound, "go vet can rewrite source files");
            }
            _ => {
                mark_configuration_pending(&mut resolved.bound, "go vet output mode is unresolved");
            }
        }
        return;
    }
    if !test {
        return;
    }

    let compile_only = go_boolean_option(&resolved.bound, invocation, "c").unwrap_or(false);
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

fn go_boolean_option(
    bound: &BoundInvocation,
    invocation: &ProjectedInvocation,
    name: &str,
) -> Option<bool> {
    let Some((flag_name, span)) = bound.owned_option_flags.iter().rev().find_map(|owner| {
        match owner {
            ArgumentBindingSource::FollowingFlag { flag_name, flag_span }
                if go_flag_name(flag_name.as_str()) == name => Some((flag_name, flag_span)),
            _ => None,
        }
    }) else {
        return Some(false);
    };
    invocation
        .args
        .iter()
        .rev()
        .filter(|arg| arg.span == *span)
        .find_map(|arg| {
            let structure = argument_structure(arg);
            let word = structure.exact_value()?;
            let (flag, value) = word.split_once('=').unwrap_or((word, "true"));
            (flag == flag_name.as_str()).then_some(match value {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
                "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
                _ => None,
            })
        })
        .flatten()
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
