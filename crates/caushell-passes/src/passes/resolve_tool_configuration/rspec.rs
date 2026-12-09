use std::path::Path;

use caushell_parse::{CommandFact, SourceSpan};
use caushell_profile::{
    CommandProfile, FlagOperandMode, InvocationRuntimeContext, OptionScopePolicy,
    ProjectedInvocation, argument_structure, declared_options, project_invocation,
    root_option_ownership,
};
use caushell_runner::ExecutionAccountHome;
use caushell_types::{FilesystemEntry, PathTargetAccess, SemanticResolution};

use super::{Expansion, InputOutcome, runtime_token};
use crate::path::{expand_home_path_spelling, namespace::NamespaceResolver, normalize_shell_path};
use crate::support::ExecutionResolveRecordRef;

pub(super) fn expand(
    expansion: &mut Expansion<'_>,
    record: ExecutionResolveRecordRef<'_>,
    invocation: &ProjectedInvocation,
    command: &CommandFact,
) -> bool {
    let environment = record.environment();
    let posix = environment
        .scalar("POSIXLY_CORRECT")
        .map(|value| value.is_some())
        .ok();
    let profile = expansion.profile;
    let leading = (posix != Some(false)).then(|| CommandProfile {
        option_scope: OptionScopePolicy::LeadingOptions,
        ..profile.clone()
    });
    let parse = |invocation: &ProjectedInvocation| -> Option<Options> {
        match posix {
            Some(false) => Options::parse(profile, invocation),
            Some(true) => Options::parse(leading.as_ref()?, invocation),
            None => {
                let regular = Options::parse(profile, invocation)?;
                (Options::parse(leading.as_ref()?, invocation)? == regular).then_some(regular)
            }
        }
    };

    let Some(cli) = parse(invocation) else {
        return false;
    };
    let mut options = Options::default();
    let span = &command.span;
    if let Some(path) = cli.value(&["-O", "--options"]) {
        read_options(expansion, &parse, command, path, &mut options);
    } else {
        let home = match environment.scalar("HOME") {
            Ok(Some(path)) => Some(path.starts_with('/').then(|| path.to_owned())),
            Ok(None) => match expansion.view.execution_account_home() {
                ExecutionAccountHome::Present(path) => Some(Some(path)),
                ExecutionAccountHome::Absent => Some(None),
                ExecutionAccountHome::Unknown => None,
            },
            Err(_) => None,
        };
        let xdg = match environment.scalar("XDG_CONFIG_HOME") {
            Ok(Some(path)) if !path.starts_with('~') => Some(Some(path.to_owned())),
            Ok(Some(path)) => home
                .as_ref()
                .and_then(|home| expand_home_path_spelling(path, home.as_deref()).map(Some)),
            Ok(None) => home
                .as_ref()
                .map(|path| path.as_ref().map(|home| format!("{home}/.config"))),
            Err(_) => None,
        };
        let fallback = match xdg {
            Some(Some(dir)) => {
                let absolute = if dir.starts_with('/') {
                    Some(dir)
                } else {
                    expansion.cwd.map(|cwd| format!("{cwd}/{dir}"))
                };
                if let Some(absolute) = absolute {
                    let path = format!(
                        "{}/rspec/options",
                        normalize_shell_path(&absolute).trim_end_matches('/')
                    );
                    read_options(expansion, &parse, command, &path, &mut options)
                        == InputOutcome::Missing
                } else {
                    expansion.error("RSpec global configuration working directory is not known");
                    false
                }
            }
            Some(None) => true,
            None => {
                expansion.error("RSpec global configuration path is unknown");
                false
            }
        };
        if fallback {
            match home {
                Some(Some(home)) => {
                    read_options(
                        expansion,
                        &parse,
                        command,
                        &format!("{home}/.rspec"),
                        &mut options,
                    );
                }
                Some(None) => {}
                None => expansion.error("RSpec home configuration path is unknown"),
            }
        }
        for path in [".rspec", ".rspec-local"] {
            read_options(expansion, &parse, command, path, &mut options);
        }
    }
    options.merge(cli);

    for mut option in options.flags {
        if matches!(option.name.as_str(), "-r" | "--require")
            && let Some(path) = option.value.as_mut()
        {
            resolve_require(expansion, path);
        }
        expansion.push(&option.name, &option.span);
        if let Some(value) = option.value {
            expansion.push(&value, &option.span);
        }
    }
    if !options.positionals.is_empty() {
        expansion.push("--", span);
        for (text, span) in options.positionals {
            expansion.push(&text, &span);
        }
    }
    true
}

fn read_options(
    expansion: &mut Expansion<'_>,
    parse: &impl Fn(&ProjectedInvocation) -> Option<Options>,
    command: &CommandFact,
    path: &str,
    accumulated: &mut Options,
) -> InputOutcome {
    let path = if path == "-" { "./-" } else { path };
    let (path, bytes) = match expansion.observe_file(path, true) {
        Ok(observation) => observation,
        Err(outcome) => return outcome,
    };
    let parsed = config_words(&bytes).and_then(|words| {
        let mut config = command.clone();
        config.tokens = words
            .iter()
            .map(|word| runtime_token(word, &command.span))
            .collect();
        let invocation = project_invocation(&config, InvocationRuntimeContext::default());
        parse(&invocation).ok_or("option syntax or ordering is unresolved")
    });
    match parsed {
        Ok(mut options) => {
            options.positionals.clear();
            accumulated.merge(options);
            InputOutcome::Loaded
        }
        Err(reason) => {
            expansion.error(format!("RSpec options in {path}: {reason}"));
            InputOutcome::Unknown
        }
    }
}

#[derive(Default, PartialEq, Eq)]
struct Options {
    flags: Vec<OptionArgument>,
    positionals: Vec<(String, SourceSpan)>,
}

#[derive(PartialEq, Eq)]
struct OptionArgument {
    name: String,
    value: Option<String>,
    span: SourceSpan,
}

impl Options {
    fn parse(profile: &CommandProfile, invocation: &ProjectedInvocation) -> Option<Self> {
        let words = invocation
            .args
            .iter()
            .map(|arg| argument_structure(arg).exact_value().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        let ownership = root_option_ownership(profile, invocation)?;
        if ownership.ownership_unresolved || ownership.error.is_some() {
            return None;
        }
        let declarations = declared_options(profile).ok()?;
        let mut result = Self::default();
        for group in ownership.flags.chunk_by(|left, right| left.0 == right.0) {
            let index = group[0].0;
            let word = &words[index];
            let mut short_end = 1;
            for (_, name) in group {
                let flag = name.as_str();
                let mode = declarations.get(flag)?;
                let value = match mode {
                    None => None,
                    Some(FlagOperandMode::NextArg) => {
                        let attached = if flag.starts_with("--") {
                            word.split_once('=').map(|(_, value)| value)
                        } else {
                            let operand = word.get(short_end + flag.len() - 1..)?;
                            (!operand.is_empty()).then_some(operand)
                        };
                        Some(
                            attached
                                .or_else(|| words.get(index + 1).map(String::as_str))?
                                .to_owned(),
                        )
                    }
                    _ => return None,
                };
                short_end += flag.len() - 1;
                result.flags.push(OptionArgument {
                    name: flag.to_owned(),
                    value,
                    span: invocation.args[index].span.clone(),
                });
            }
        }
        result.positionals.extend(
            ownership
                .positionals
                .into_iter()
                .flatten()
                .chain(ownership.scope.end_index..words.len())
                .map(|index| (words[index].clone(), invocation.args[index].span.clone())),
        );
        Some(result)
    }

    fn value(&self, names: &[&str]) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|opt| names.contains(&opt.name.as_str()))?
            .value
            .as_deref()
    }

    fn merge(&mut self, mut source: Self) {
        let formatter = |flag: &OptionArgument| {
            matches!(flag.name.as_str(), "-f" | "--format" | "-o" | "--out")
        };
        if source.flags.iter().any(formatter) {
            self.flags.retain(|flag| !formatter(flag));
        }
        if let Some(last) = source
            .flags
            .iter()
            .rposition(|flag| flag.name == "--default-path")
        {
            self.flags.retain(|flag| flag.name != "--default-path");
            let effective = source.flags.remove(last);
            source.flags.retain(|flag| flag.name != "--default-path");
            source.flags.push(effective);
        }
        self.flags.extend(
            source
                .flags
                .into_iter()
                .filter(|flag| !matches!(flag.name.as_str(), "-O" | "--options")),
        );
        self.positionals = source.positionals;
    }
}

fn resolve_require(expansion: &mut Expansion<'_>, spelling: &mut String) {
    let explicit =
        spelling.starts_with('/') || spelling.starts_with("./") || spelling.starts_with("../");
    if spelling.ends_with(".rb") && explicit {
        return;
    }
    if !explicit || Path::new(spelling).extension().is_some() {
        expansion.error("RSpec require target is unresolved");
        return;
    }
    let candidate = format!("{spelling}.rb");
    let absolute = if candidate.starts_with('/') {
        candidate.clone()
    } else if let Some(cwd) = expansion.cwd {
        format!("{cwd}/{candidate}")
    } else {
        expansion.error("RSpec require working directory is not known");
        return;
    };
    let mut namespace = NamespaceResolver::new(expansion.view.clone());
    let (resolution, observations) = namespace.resolve(&absolute, PathTargetAccess::Follow);
    if let SemanticResolution::Resolved { value } = resolution
        && let Some(path) = value.concrete_path()
        && !super::touches(expansion.namespace_writes, path)
        && !super::touches(expansion.namespace_writes, &normalize_shell_path(&absolute))
        && observations.iter().any(|observation| {
            observation.path == path && observation.entry == FilesystemEntry::File
        })
    {
        *spelling = candidate;
    } else {
        expansion.error("RSpec require target is unresolved");
    }
}

fn config_words(bytes: &[u8]) -> Result<Vec<String>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "options are not UTF-8")?;
    if text.contains("<%") || text.contains('\0') {
        return Err("options require ERB evaluation or contain NUL");
    }

    // RSpec applies Ruby Shellwords to each line. These are tool argv words.
    let mut words = Vec::new();
    for line in text.lines().filter(|line| !line.trim_start().starts_with('#')) {
        let mut chars = line.chars();
        let mut word = String::new();
        let mut started = false;
        let mut quote = None;
        while let Some(ch) = chars.next() {
            match (quote, ch) {
                (None, ch) if ch.is_ascii_whitespace() || ch == '\u{b}' => {
                    if std::mem::take(&mut started) {
                        words.push(std::mem::take(&mut word));
                    }
                    continue;
                }
                (None, '\'' | '"') => quote = Some(ch),
                (Some(close), ch) if close == ch => quote = None,
                (None | Some('"'), '\\') => {
                    let next = chars.next().ok_or("unfinished escape")?;
                    if quote.is_some() && !matches!(next, '$' | '\u{60}' | '"' | '\\') {
                        word.push('\\');
                    }
                    word.push(next);
                }
                _ => word.push(ch),
            }
            started = true;
        }
        if quote.is_some() {
            return Err("unclosed quote");
        }
        if started {
            words.push(word);
        }
    }
    Ok(words)
}
