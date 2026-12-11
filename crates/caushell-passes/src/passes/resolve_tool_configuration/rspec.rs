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
use crate::support::ruby_shell_words::ruby_shell_words;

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
    match environment.scalar("SPEC_OPTS") {
        Ok(Some(text)) if !text.is_empty() => {
            let parsed =
                ruby_shell_words(text).and_then(|words| parse_words(&parse, command, words));
            match parsed {
                Ok(mut parsed) => {
                    parsed.positionals = std::mem::take(&mut options.positionals);
                    options.merge(parsed);
                }
                Err(reason) => expansion.error(format!("RSpec SPEC_OPTS: {reason}")),
            }
        }
        Err(_) => expansion.error("RSpec SPEC_OPTS is unknown"),
        Ok(_) => {}
    }
    let default_path = options
        .value(&["--default-path"])
        .unwrap_or("spec")
        .to_owned();
    if options.positionals.is_empty()
        && !options
            .flags
            .iter()
            .any(|option| matches!(option.name.as_str(), "-h" | "--help" | "-v" | "--version"))
    {
        options
            .positionals
            .push((default_path.clone(), span.clone()));
    }

    let load_paths = options
        .flags
        .iter()
        .any(|option| {
            matches!(option.name.as_str(), "-r" | "--require")
                && option.value.as_deref().is_some_and(bare_require)
        })
        .then(|| {
            rspec_load_paths(
                expansion,
                &options,
                &default_path,
                environment.scalar("RUBYLIB").ok(),
            )
        })
        .flatten();
    for mut option in options.flags {
        if matches!(option.name.as_str(), "-r" | "--require")
            && let Some(path) = option.value.as_mut()
        {
            if let Some(resolved) =
                require_path(expansion, path, load_paths.as_deref())
            {
                *path = resolved;
            } else {
                expansion.error("RSpec require target is unresolved");
            }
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
    let parsed = config_words(&bytes).and_then(|words| parse_words(parse, command, words));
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

fn parse_words(
    parse: &impl Fn(&ProjectedInvocation) -> Option<Options>,
    command: &CommandFact,
    words: Vec<String>,
) -> Result<Options, &'static str> {
    let mut config = command.clone();
    config.tokens = words.iter().map(|word| runtime_token(word, &command.span)).collect();
    let invocation = project_invocation(&config, InvocationRuntimeContext::default());
    parse(&invocation).ok_or("option syntax or ordering is unresolved")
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

fn bare_require(spelling: &str) -> bool {
    !spelling.starts_with(['/', '~']) && !spelling.starts_with("./") && !spelling.starts_with("../")
}

fn rspec_load_paths(
    expansion: &Expansion<'_>,
    options: &Options,
    default_path: &str,
    rubylib: Option<Option<&str>>,
) -> Option<Vec<String>> {
    let cwd = expansion.cwd?;
    let mut namespace = NamespaceResolver::new(expansion.view.clone());
    let mut project_dirs = Vec::new();
    for directory in ["lib", default_path] {
        if observed_entry(expansion, &mut namespace, &in_directory(cwd, directory))?
            == FilesystemEntry::Directory
        {
            project_dirs.push(directory);
        }
    }

    // RSpec prepends -I entries, then lib and the effective default path.
    let mut paths: Vec<String> = options
        .flags
        .iter()
        .filter(|option| option.name == "-I")
        .filter_map(|option| option.value.as_deref())
        .flat_map(|value| value.split(':'))
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();
    paths.reverse();
    paths.extend(
        rubylib
            .flatten()
            .into_iter()
            .flat_map(|value| value.split(':'))
            .filter(|path| !path.is_empty())
            .map(str::to_owned),
    );
    if project_dirs.is_empty() {
        return Some(paths);
    }

    // Existing entries keep their position when RSpec adds project directories.
    rubylib?;
    let mut root = ".";
    for directory in Path::new(cwd).ancestors() {
        let directory = directory.to_str()?;
        let marker = in_directory(directory, "spec");
        if observed_entry(expansion, &mut namespace, &marker)? != FilesystemEntry::Missing {
            root = directory;
            break;
        }
    }
    for directory in project_dirs {
        let path = in_directory(root, directory.trim_start_matches('/'));
        if !paths.contains(&path) {
            paths.insert(0, path);
        }
    }
    Some(paths)
}

fn require_path(
    expansion: &Expansion<'_>,
    spelling: &str,
    load_paths: Option<&[String]>,
) -> Option<String> {
    if spelling.is_empty() || spelling.starts_with('~') {
        return None;
    }
    let bare = bare_require(spelling);
    let filename = if spelling.ends_with(".rb") {
        if !bare {
            return Some(spelling.to_owned());
        }
        spelling.to_owned()
    } else if Path::new(spelling).extension().is_none() {
        format!("{spelling}.rb")
    } else {
        return None;
    };
    let mut namespace = NamespaceResolver::new(expansion.view.clone());
    if !bare {
        let path = if filename.starts_with('/') {
            filename
        } else {
            in_directory(expansion.cwd?, &filename)
        };
        return (observed_entry(expansion, &mut namespace, &path)? == FilesystemEntry::File)
            .then_some(path);
    }

    for directory in load_paths? {
        if directory.starts_with('~') {
            return None;
        }
        let directory = normalize_shell_path(&in_directory(expansion.cwd?, directory));
        if observed_entry(expansion, &mut namespace, &directory)? != FilesystemEntry::Directory {
            continue;
        }
        let path = normalize_shell_path(&in_directory(&directory, &filename));
        if observed_entry(expansion, &mut namespace, &path)? == FilesystemEntry::File {
            return Some(path);
        }
    }
    None
}

fn in_directory(directory: &str, path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", directory.trim_end_matches('/'))
    }
}

fn observed_entry(
    expansion: &Expansion<'_>,
    namespace: &mut NamespaceResolver,
    spelling: &str,
) -> Option<FilesystemEntry> {
    let (resolution, observations) = namespace.resolve(spelling, PathTargetAccess::Follow);
    let SemanticResolution::Resolved { value } = resolution else {
        return None;
    };
    let path = value.concrete_path()?;
    if expansion.namespace_writes.iter().any(|write| {
        write.as_ref().is_none_or(|write| {
            caushell_query::path_is_within_root(path, write)
                || observations
                    .iter()
                    .any(|entry| caushell_query::path_is_within_root(&entry.path, write))
        })
    }) {
        return None;
    }
    if path == "/" {
        return Some(FilesystemEntry::Directory);
    }
    observations
        .into_iter()
        .find(|entry| entry.path == path)
        .map(|entry| entry.entry)
}

fn config_words(bytes: &[u8]) -> Result<Vec<String>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "options are not UTF-8")?;
    if text.contains("<%") || text.contains('\0') {
        return Err("options require ERB evaluation or contain NUL");
    }

    let mut words = Vec::new();
    for line in text.lines().filter(|line| !line.trim_start().starts_with('#')) {
        words.extend(ruby_shell_words(line)?);
    }
    Ok(words)
}
