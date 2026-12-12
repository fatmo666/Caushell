use std::{
    collections::{BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

use caushell_profile::{
    BoundInvocation, Effect, EffectKind, EffectTarget, ExecutionEnvironment, PathAccessKind,
    PathPurpose, ProjectedArgKind, ProjectedInvocation, ToolConventionPathTarget, argument_structure,
    mark_configuration_pending,
};
use caushell_runner::{MAX_SOURCE_FILE_BYTES, RunnerContext};
use caushell_types::{
    DirectoryEntry, DirectoryEntryKind, DirectoryReadLimits, FilesystemEntry, PathNamespaceEffect,
};
use syn::{Attribute, Expr, Item, Lit, Meta, Token, ext::IdentExt, parse::ParseStream};
use toml::{Table, Value};

use super::{ConfigurationFiles, existing_path};
use crate::path::{normalize_shell_path, shell_pattern_matches_path};
use crate::support::{PathMutationFilter, config_tasks::decoded_task_arguments};

fn forwarded_arguments(invocation: &ProjectedInvocation) -> Option<Vec<String>> {
    invocation.args.iter()
        .skip_while(|arg| arg.kind != ProjectedArgKind::DashDash)
        .skip(1)
        .map(|arg| argument_structure(arg).exact_value().map(str::to_owned))
        .collect()
}

pub(super) fn resolve_clippy_arguments(bound: &mut BoundInvocation, invocation: &ProjectedInvocation) {
    let Some(arguments) = forwarded_arguments(invocation) else {
        mark_configuration_pending(bound, "Clippy compiler arguments are unresolved");
        return;
    };
    let mut arguments = arguments.iter().map(String::as_str);
    while let Some(argument) = arguments.next() {
        let (option, inline) = argument
            .split_once('=')
            .map_or((argument, None), |(name, value)| (name, Some(value)));
        if matches!(option, "--cap-lints" | "--diagnostic-width") {
            let value = inline.or_else(|| arguments.next());
            let recognized = if option == "--diagnostic-width" {
                value.is_some_and(|width| width.parse::<usize>().is_ok())
            } else {
                matches!(value, Some("allow" | "warn" | "force-warn" | "deny" | "forbid"))
            };
            if !recognized {
                mark_configuration_pending(bound, "Clippy forwards unmodeled compiler arguments");
                return;
            }
            continue;
        }
        let level = ["-A", "-W", "-D", "-F"]
            .into_iter()
            .find_map(|flag| argument.strip_prefix(flag));
        let lint = match level {
            Some("") => arguments.next(),
            Some(lint) => Some(lint),
            None => match option {
                "--allow" | "--warn" | "--deny" | "--forbid" | "--force-warn" => {
                    inline.or_else(|| arguments.next())
                }
                _ => None,
            },
        };
        if !lint.is_some_and(|name| {
            !name.is_empty()
                && name.as_bytes()[0].is_ascii_alphabetic()
                && name.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':')
                })
        }) {
            mark_configuration_pending(bound, "Clippy forwards unmodeled compiler arguments");
            return;
        }
    }
}

pub(super) fn resolve(
    cwd: Option<&str>,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
    directory_unchanged: &dyn Fn(&[&str], &PathMutationFilter<'_>) -> bool,
    ctx: &mut RunnerContext,
    bound: &mut BoundInvocation,
    invocation: &ProjectedInvocation,
) {
    if !matches!(environment.scalar("RUSTFMT"), Ok(None | Some("rustfmt"))) {
        mark_configuration_pending(bound, "cargo fmt uses a custom or unresolved formatter");
        return;
    }
    if environment.scalar("CARGO_ALIAS_FMT") != Ok(None) {
        mark_configuration_pending(bound, "cargo fmt uses a configured or unresolved alias");
        return;
    }
    if let Err(detail) = default_cargo_alias(cwd, environment, files) {
        mark_configuration_pending(bound, detail);
        return;
    }
    let Some(packages) = decoded_task_arguments(bound, "format_packages") else {
        mark_configuration_pending(bound, "cargo fmt package selection is unresolved");
        return;
    };
    let Some(additional_sources) = decoded_task_arguments(bound, "additional_sources") else {
        mark_configuration_pending(bound, SOURCE_UNRESOLVED);
        return;
    };
    if forwarded_arguments(invocation).as_deref() != Some(additional_sources.as_slice()) {
        mark_configuration_pending(bound, "cargo fmt forwards unmodeled formatter arguments");
        return;
    }
    let all = bound.applied_modifiers.iter().any(|modifier| modifier.as_str() == "all");
    let mut discovery = FormatterSources {
        files,
        directory_unchanged,
        ctx,
        environment,
        plain_config_dirs: BTreeSet::new(),
        sources: BTreeSet::new(),
        visited: BTreeSet::new(),
        unresolved_source: None,
        packages: if all { &[] } else { &packages },
        all,
    };
    let result = (|| {
        let directory = Path::new(cwd.ok_or(MANIFEST_UNRESOLVED)?);
        discovery.find_project(directory)?;
        for path in additional_sources {
            discovery.target(directory.join(path))?;
        }
        Ok::<_, &'static str>(())
    })();
    if let Err(detail) = result {
        let reason = match discovery.unresolved_source.as_deref() {
            Some(path) => format!("{detail}: {path}"),
            None => detail.to_owned(),
        };
        mark_configuration_pending(bound, reason);
    }
    for path in discovery.sources {
        let mut effect = Effect::new(EffectKind::WritePath);
        effect.target = EffectTarget::ToolConventionPath(ToolConventionPathTarget {
            path,
            convention: "rustfmt.source".into(),
            purpose: Some(PathPurpose::GenericOperand),
        });
        effect.path_access = Some(PathAccessKind::ContentOpen);
        effect.namespace_effect = Some(PathNamespaceEffect::RegularFileWrite);
        bound.effects.push(effect);
    }
}

type DiscoveryResult<T> = Result<T, &'static str>;
const MANIFEST: &str = "Cargo.toml";
const MANIFEST_UNRESOLVED: &str = "cargo fmt manifest is unresolved";
const SOURCE_UNRESOLVED: &str = "cargo fmt source file is unresolved";
const DIRECTORY_UNRESOLVED: &str = "cargo fmt source directory is unresolved";

fn default_cargo_alias(
    cwd: Option<&str>,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
) -> DiscoveryResult<()> {
    const CONFIG: &str = "cargo fmt launcher configuration is unresolved";
    let cwd = Path::new(cwd.ok_or(MANIFEST_UNRESOLVED)?);
    let cargo_home = match environment.scalar("CARGO_HOME").map_err(|_| CONFIG)? {
        Some(path) if !path.is_empty() => Some(cwd.join(path)),
        _ => environment
            .scalar("HOME")
            .map_err(|_| CONFIG)?
            .map(|home| cwd.join(home).join(".cargo")),
    };
    let directories = cwd
        .ancestors()
        .map(|dir| dir.join(".cargo"))
        .chain(cargo_home);
    for dir in directories {
        for name in ["config", "config.toml"] {
            let path = dir.join(name);
            let Some(file) = files.find(path_text(&path)?).map_err(|_| CONFIG)? else {
                continue;
            };
            let config = file
                .with_text(files.view, str::parse::<Table>)
                .and_then(Result::ok)
                .ok_or(CONFIG)?;
            if config
                .get("alias")
                .and_then(|aliases| aliases.get("fmt"))
                .is_some()
            {
                return Err("cargo fmt dispatches through a configured alias");
            }
            if config
                .get("include")
                .is_some_and(|include| !include.as_array().is_some_and(Vec::is_empty))
            {
                return Err(CONFIG);
            }
            break;
        }
    }
    Ok(())
}

fn check_rustfmt_output_mode(
    directory: &Path,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
) -> DiscoveryResult<()> {
    const CONFIG: &str = "rustfmt output configuration is unresolved";
    fn output_mode(
        directory: &Path,
        files: &mut ConfigurationFiles<'_>,
    ) -> DiscoveryResult<Option<()>> {
        for name in [".rustfmt.toml", "rustfmt.toml"] {
            let path = directory.join(name);
            let Some(file) = files.find(path_text(&path)?).map_err(|_| CONFIG)? else {
                continue;
            };
            if !file.is_regular(files.view) {
                continue;
            }
            let config = file
                .with_text(files.view, str::parse::<Table>)
                .and_then(Result::ok)
                .ok_or(CONFIG)?;
            if config.get("make_backup").and_then(Value::as_bool) == Some(true) {
                return Err("rustfmt backup mode has additional output paths");
            }
            return Ok(Some(()));
        }
        Ok(None)
    }

    for dir in directory.ancestors() {
        if output_mode(dir, files)?.is_some() {
            return Ok(());
        }
    }
    let home = environment
        .scalar("HOME")
        .map_err(|_| CONFIG)?
        .filter(|home| Path::new(home).is_absolute())
        .map(Path::new);
    if let Some(home) = home
        && output_mode(home, files)?.is_some()
    {
        return Ok(());
    }
    let xdg = environment
        .scalar("XDG_CONFIG_HOME")
        .map_err(|_| CONFIG)?
        .filter(|path| Path::new(path).is_absolute())
        .map(PathBuf::from);
    let unix_config = xdg.or_else(|| home.map(|home| home.join(".config")));
    for user_config in unix_config
        .into_iter()
        .chain(home.map(|home| home.join("Library/Application Support")))
    {
        output_mode(&user_config.join("rustfmt"), files)?;
    }
    Ok(())
}

struct FormatterSources<'a, 'files, 'env> {
    files: &'a mut ConfigurationFiles<'files>,
    directory_unchanged: &'a dyn Fn(&[&str], &PathMutationFilter<'_>) -> bool,
    ctx: &'a mut RunnerContext,
    environment: &'a ExecutionEnvironment<'env>,
    plain_config_dirs: BTreeSet<PathBuf>,
    sources: BTreeSet<String>,
    visited: BTreeSet<(String, PathBuf, PathBuf)>,
    unresolved_source: Option<String>,
    packages: &'env [String],
    all: bool,
}

impl FormatterSources<'_, '_, '_> {
    fn find_project(&mut self, cwd: &Path) -> DiscoveryResult<()> {
        let mut root_manifest = None;
        for parent in cwd.ancestors() {
            let path = parent.join(MANIFEST);
            if let Some(document) = self.read_manifest(&path)? {
                root_manifest = Some(document);
                break;
            }
        }
        let (manifest, document) = root_manifest.ok_or(MANIFEST_UNRESOLVED)?;
        let mut projects = VecDeque::from([(manifest, document)]);
        let mut seen = BTreeSet::new();
        while let Some((manifest, document)) = projects.pop_front() {
            let (manifest, document) = if self.all || !self.packages.is_empty() {
                self.workspace_for(manifest, document)?
            } else {
                (manifest, document)
            };
            if !seen.insert(manifest.clone()) {
                continue;
            }
            let mut external = Vec::new();
            self.workspace_targets(&manifest, &document, &mut external)?;
            for path in external {
                if let Some(project) = self.read_manifest(&path)? {
                    projects.push_back(project);
                }
            }
        }
        Ok(())
    }

    fn workspace_for(&mut self, manifest: PathBuf, document: Table) -> DiscoveryResult<(PathBuf, Table)> {
        if document.get("workspace").is_some() {
            return Ok((manifest, document));
        }
        let directory = manifest.parent().ok_or(MANIFEST_UNRESOLVED)?;
        if let Some(root) = document.get("package")
            .and_then(|package| package.get("workspace"))
            .and_then(Value::as_str)
        {
            return self.read_manifest(&directory.join(root).join(MANIFEST))?
                .ok_or(MANIFEST_UNRESOLVED);
        }
        for parent in directory.ancestors().skip(1) {
            if let Some((root, candidate)) = self.read_manifest(&parent.join(MANIFEST))?
                && let Some(workspace) = candidate.get("workspace").and_then(Value::as_table)
            {
                let relative = directory.strip_prefix(parent).unwrap_or(directory);
                if !excluded_member(relative, &string_list(workspace, "exclude")?) {
                    return Ok((root, candidate));
                }
                break;
            }
        }
        Ok((manifest, document))
    }

    fn workspace_targets(
        &mut self,
        root_manifest: &Path,
        document: &Table,
        external: &mut Vec<PathBuf>,
    ) -> DiscoveryResult<()> {
        let root = root_manifest.parent().ok_or(MANIFEST_UNRESOLVED)?;
        let empty_workspace = Table::new();
        let workspace = document.get("workspace").and_then(Value::as_table);
        self.package_targets(
            root,
            document,
        )?;
        if workspace.is_none() && !self.all {
            return Ok(());
        }
        let workspace = workspace.unwrap_or(&empty_workspace);

        let exclusions = string_list(workspace, "exclude")?;
        let mut pending = VecDeque::new();
        for member in string_list(workspace, "members")? {
            for path in self.members(root, member)? {
                pending.push_back(path.join(MANIFEST));
            }
        }
        pending.extend(local_dependencies(root, root, document, workspace)?);

        let mut seen = BTreeSet::from([root_manifest.to_path_buf()]);
        while let Some(path) = pending.pop_front() {
            let canonical = normalize_shell_path(path_text(&path)?);
            let lexical = Path::new(&canonical);
            let Ok(relative) = lexical.strip_prefix(root) else {
                if self.all {
                    external.push(path);
                }
                continue;
            };
            let excluded = relative.parent().is_some_and(|dir| excluded_member(dir, &exclusions));
            if excluded {
                if self.all {
                    external.push(path);
                }
                continue;
            }
            let spelling = path_text(&path)?;
            let Some(target) = existing_path(&mut self.files.namespace, spelling)
                .map_err(|_| MANIFEST_UNRESOLVED)?
            else {
                continue;
            };
            if !seen.insert(PathBuf::from(&target)) {
                continue;
            }
            let (manifest, document) = self.read_manifest(&path)?.ok_or(MANIFEST_UNRESOLVED)?;
            self.package_targets(manifest.parent().ok_or(MANIFEST_UNRESOLVED)?, &document)?;
            pending.extend(local_dependencies(
                root,
                manifest.parent().ok_or(MANIFEST_UNRESOLVED)?,
                &document,
                workspace,
            )?);
        }
        Ok(())
    }

    fn read_manifest(&mut self, path: &Path) -> DiscoveryResult<Option<(PathBuf, Table)>> {
        let path = path_text(path)?;
        let Some(file) = self.files.find(path).map_err(|_| MANIFEST_UNRESOLVED)? else {
            return Ok(None);
        };
        let document = file
            .with_text(self.files.view, str::parse::<Table>)
            .and_then(Result::ok)
            .ok_or(MANIFEST_UNRESOLVED)?;
        Ok(Some((PathBuf::from(file.target), document)))
    }

    fn members(&mut self, root: &Path, pattern: &str) -> DiscoveryResult<Vec<PathBuf>> {
        if !pattern.contains(['*', '?', '[']) {
            return Ok(vec![root.join(pattern)]);
        }
        if pattern.contains("**") || Path::new(pattern).is_absolute() {
            return Err("cargo fmt workspace member pattern is unresolved");
        }
        let mut matches = vec![root.to_path_buf()];
        for component in pattern.split('/').filter(|part| !part.is_empty()) {
            if component.contains(['*', '?', '[']) {
                let mut next = Vec::new();
                let selects_member = |path: &Path, _| {
                    path.components()
                        .next()
                        .and_then(|entry| entry.as_os_str().to_str())
                        .is_some_and(|name| shell_pattern_matches_path(component, name))
                };
                for directory in &matches {
                    for entry in self.entries(directory, &selects_member)? {
                        if matches!(
                            entry.kind,
                            DirectoryEntryKind::Directory | DirectoryEntryKind::Symlink
                        ) && shell_pattern_matches_path(component, &entry.name)
                        {
                            next.push(directory.join(entry.name));
                        }
                    }
                }
                matches = next;
            } else {
                for path in &mut matches {
                    path.push(component);
                }
            }
        }
        Ok(matches)
    }

    fn entries(
        &mut self,
        path: &Path,
        selects_entry: &PathMutationFilter<'_>,
    ) -> DiscoveryResult<Vec<DirectoryEntry>> {
        let path = path_text(path)?;
        if !(self.directory_unchanged)(&[path], selects_entry) {
            return Err(DIRECTORY_UNRESOLVED);
        }
        let Some(directory) =
            existing_path(&mut self.files.namespace, path).map_err(|_| DIRECTORY_UNRESOLVED)?
        else {
            return Ok(Vec::new());
        };
        if self.files.view.entry(&directory) != FilesystemEntry::Directory {
            return Ok(Vec::new());
        }
        if directory != path && !(self.directory_unchanged)(&[&directory], selects_entry) {
            return Err(DIRECTORY_UNRESOLVED);
        }
        let entries = self.ctx.read_directory(&directory, 0);
        Ok(entries
            .complete_entries(&directory, DirectoryReadLimits::default())
            .ok_or(DIRECTORY_UNRESOLVED)?
            .to_vec())
    }

    fn package_targets(&mut self, directory: &Path, manifest: &Table) -> DiscoveryResult<()> {
        let Some(package) = manifest.get("package").and_then(Value::as_table) else {
            return Ok(());
        };
        if !self.packages.is_empty()
            && !package.get("name").and_then(Value::as_str)
                .is_some_and(|name| self.packages.iter().any(|selected| selected == name))
        {
            return Ok(());
        }
        let lib = manifest.get("lib").and_then(Value::as_table);
        if lib.is_some() || package.get("autolib").and_then(Value::as_bool) != Some(false) {
            let path = lib.and_then(|lib| lib.get("path")).and_then(Value::as_str);
            self.target(directory.join(path.unwrap_or("src/lib.rs")))?;
        }
        match package.get("build") {
            Some(Value::Boolean(false)) => {}
            Some(Value::String(path)) => self.target(directory.join(path))?,
            _ => self.target(directory.join("build.rs"))?,
        }
        for (kind, auto, subdir) in [
            ("bin", "autobins", "src/bin"),
            ("example", "autoexamples", "examples"),
            ("test", "autotests", "tests"),
            ("bench", "autobenches", "benches"),
        ] {
            let targets = manifest.get(kind).and_then(Value::as_array);
            for target in targets.into_iter().flatten() {
                if let Some(path) = target.get("path").and_then(Value::as_str) {
                    self.target(directory.join(path))?;
                } else {
                    let name = target
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or(MANIFEST_UNRESOLVED)?;
                    if kind == "bin" && package.get("name").and_then(Value::as_str) == Some(name) {
                        self.target(directory.join("src/main.rs"))?;
                    }
                    self.target(directory.join(subdir).join(format!("{name}.rs")))?;
                    self.target(directory.join(subdir).join(name).join("main.rs"))?;
                }
            }
            let auto_default = targets.is_none_or(Vec::is_empty)
                || package
                    .get("edition")
                    .and_then(Value::as_str)
                    .is_some_and(|edition| edition != "2015")
                || package
                    .get("edition")
                    .and_then(|edition| edition.get("workspace"))
                    .and_then(Value::as_bool)
                    == Some(true);
            if !package
                .get(auto)
                .and_then(Value::as_bool)
                .unwrap_or(auto_default)
            {
                continue;
            }
            if kind == "bin" {
                self.target(directory.join("src/main.rs"))?;
            }
            let subdir = directory.join(subdir);
            for entry in self.entries(&subdir, &selects_auto_target)? {
                if entry.name.starts_with('.') {
                    continue;
                }
                let path = subdir.join(&entry.name);
                if entry.name.ends_with(".rs") {
                    self.target(path.clone())?;
                }
                if entry.kind == DirectoryEntryKind::Directory
                    || entry.kind == DirectoryEntryKind::Symlink
                        && existing_path(&mut self.files.namespace, path_text(&path)?)
                            .map_err(|_| DIRECTORY_UNRESOLVED)?
                            .is_some_and(|target| {
                                self.files.view.entry(&target) == FilesystemEntry::Directory
                            })
                {
                    self.target(path.join("main.rs"))?;
                }
            }
        }
        Ok(())
    }

    fn target(&mut self, path: PathBuf) -> DiscoveryResult<()> {
        self.source(&path, None).map(|_| ())
    }

    // Cargo canonicalizes root targets. Rustfmt resolves modules from their source paths.
    fn source(&mut self, path: &Path, module: Option<&str>) -> DiscoveryResult<bool> {
        let result = self.load_source(path, module);
        if result.is_err() && self.unresolved_source.is_none() {
            self.unresolved_source = path.to_str().map(str::to_owned);
        }
        result
    }

    fn load_source(&mut self, path: &Path, module: Option<&str>) -> DiscoveryResult<bool> {
        let Some(file) = self
            .files
            .find(path_text(path)?)
            .map_err(|_| SOURCE_UNRESOLVED)?
        else {
            return Ok(false);
        };
        if !file.is_regular(self.files.view) {
            return Ok(false);
        }
        let parent = if module.is_some() {
            path.parent()
        } else {
            Path::new(&file.target).parent()
        }
        .ok_or(SOURCE_UNRESOLVED)?;
        let module_dir = match module {
            Some(name)
                if path.file_name().is_some_and(|file| file != "mod.rs") && !name.is_empty() =>
            {
                parent.join(name)
            }
            Some(_) => parent.to_path_buf(),
            None => {
                if !self.plain_config_dirs.contains(parent) {
                    check_rustfmt_output_mode(parent, self.environment, self.files)?;
                    self.plain_config_dirs.insert(parent.to_path_buf());
                }
                let sibling = parent.join(
                    Path::new(&file.target)
                        .file_stem()
                        .ok_or(SOURCE_UNRESOLVED)?,
                );
                match existing_path(&mut self.files.namespace, path_text(&sibling)?)
                    .map_err(|_| DIRECTORY_UNRESOLVED)?
                {
                    Some(path) if self.files.view.entry(&path) == FilesystemEntry::Directory => {
                        sibling
                    }
                    _ => parent.to_path_buf(),
                }
            }
        };
        if !self.visited.insert((
            file.target.clone(),
            parent.to_path_buf(),
            module_dir.clone(),
        )) {
            return Ok(true);
        }
        self.sources.insert(path_text(path)?.to_owned());
        if self.visited.len() > 4096 {
            return Err("cargo fmt source inspection limit reached");
        }
        let ast = file
            .with_text_limited(self.files.view, MAX_SOURCE_FILE_BYTES, syn::parse_file)
            .ok_or("cargo fmt could not read Rust source")?
            .map_err(|_| "cargo fmt could not parse Rust source")?;
        self.modules(&ast.items, parent, &module_dir)?;
        Ok(true)
    }

    fn modules(&mut self, items: &[Item], parent: &Path, module_dir: &Path) -> DiscoveryResult<()> {
        for item in items {
            match item {
                Item::Mod(module) => {
                    let ident = module.ident.unraw().to_string();
                    let (explicit, conditional) = module_paths(&module.attrs)?;
                    if let Some((_, items)) = &module.content {
                        for path in &conditional {
                            let dir = parent.join(path);
                            self.modules(items, &dir, &dir)?;
                        }
                        let dir = explicit
                            .as_ref()
                            .map_or_else(|| module_dir.join(&ident), |path| parent.join(path));
                        self.modules(items, &dir, &dir)?;
                    } else if let Some(path) = explicit {
                        self.source(&parent.join(path), Some(""))?;
                    } else {
                        for path in conditional {
                            self.source(&parent.join(path), Some(""))?;
                        }
                        // Rustfmt errors if both standard module spellings exist.
                        if !self.source(&module_dir.join(format!("{ident}.rs")), Some(&ident))? {
                            self.source(&module_dir.join(&ident).join("mod.rs"), Some(&ident))?;
                        }
                    }
                }
                Item::Macro(item)
                    if item
                        .mac
                        .path
                        .segments
                        .first()
                        .is_some_and(|p| p.ident == "cfg_if") =>
                {
                    let items = item
                        .mac
                        .parse_body_with(cfg_if_items)
                        .map_err(|_| SOURCE_UNRESOLVED)?;
                    self.modules(&items, parent, module_dir)?;
                }
                Item::Macro(item)
                    if item
                        .mac
                        .path
                        .segments
                        .last()
                        .is_some_and(|p| p.ident == "cfg_select") =>
                {
                    let items = item
                        .mac
                        .parse_body_with(cfg_select_items)
                        .map_err(|_| SOURCE_UNRESOLVED)?;
                    self.modules(&items, parent, module_dir)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn selects_auto_target(entry: &Path, effect: Option<PathNamespaceEffect>) -> bool {
    let mut parts = entry.iter();
    let Some(first) = parts.next().and_then(|part| part.to_str()) else {
        return false;
    };
    if first.starts_with('.') {
        return false;
    }
    match parts.next() {
        None => first.ends_with(".rs") || effect != Some(PathNamespaceEffect::RegularFileWrite),
        Some(file) => file == "main.rs" && parts.next().is_none(),
    }
}

fn excluded_member(relative: &Path, exclusions: &[&str]) -> bool {
    exclusions.iter().any(|pattern| {
        shell_pattern_matches_path(pattern, relative.to_str().unwrap_or_default())
    })
}

fn local_dependencies(
    root: &Path,
    directory: &Path,
    document: &Table,
    workspace: &Table,
) -> DiscoveryResult<Vec<PathBuf>> {
    let mut manifests = Vec::new();
    let targets = document.get("target").and_then(Value::as_table);
    let sections = std::iter::once(document).chain(
        targets
            .into_iter()
            .flat_map(|items| items.values().filter_map(Value::as_table)),
    );
    for section in sections {
        for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(dependencies) = section.get(kind).and_then(Value::as_table) else {
                continue;
            };
            for (name, value) in dependencies {
                let inherited = value.get("workspace").and_then(Value::as_bool) == Some(true);
                let (base, dependency) = if inherited {
                    (
                        root,
                        workspace
                            .get("dependencies")
                            .and_then(|deps| deps.get(name)),
                    )
                } else {
                    (directory, Some(value))
                };
                if let Some(path) = dependency
                    .and_then(|dep| dep.get("path"))
                    .and_then(Value::as_str)
                {
                    manifests.push(base.join(path).join(MANIFEST));
                }
            }
        }
    }
    Ok(manifests)
}

fn string_list<'a>(table: &'a Table, key: &str) -> DiscoveryResult<Vec<&'a str>> {
    match table.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| value.as_str().ok_or(MANIFEST_UNRESOLVED))
            .collect(),
        _ => Err(MANIFEST_UNRESOLVED),
    }
}

fn path_text(path: &Path) -> DiscoveryResult<&str> {
    path.to_str().ok_or(SOURCE_UNRESOLVED)
}

fn module_paths(attrs: &[Attribute]) -> DiscoveryResult<(Option<String>, Vec<String>)> {
    let mut explicit = None;
    let mut conditional = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("path") {
            if explicit.is_none() {
                explicit = Some(path_attribute(&attr.meta)?);
            }
        } else if attr.path().is_ident("cfg_attr") {
            cfg_paths(&attr.meta, &mut conditional)?;
        }
    }
    Ok((explicit, conditional))
}

fn cfg_paths(attribute: &Meta, paths: &mut Vec<String>) -> DiscoveryResult<()> {
    let attributes = attribute
        .require_list()
        .map_err(|_| SOURCE_UNRESOLVED)?
        .parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)
        .map_err(|_| SOURCE_UNRESOLVED)?;
    for attribute in attributes.iter().skip(1) {
        if attribute.path().is_ident("path") {
            paths.push(path_attribute(attribute)?);
        } else if attribute.path().is_ident("cfg_attr") {
            cfg_paths(attribute, paths)?;
        }
    }
    Ok(())
}

fn path_attribute(attribute: &Meta) -> DiscoveryResult<String> {
    match &attribute
        .require_name_value()
        .map_err(|_| SOURCE_UNRESOLVED)?
        .value
    {
        Expr::Lit(literal) => match &literal.lit {
            Lit::Str(path) => Ok(path.value()),
            _ => Err(SOURCE_UNRESOLVED),
        },
        _ => Err(SOURCE_UNRESOLVED),
    }
}

fn cfg_if_items(input: ParseStream<'_>) -> syn::Result<Vec<Item>> {
    let mut items = Vec::new();
    input.parse::<Token![if]>()?;
    loop {
        input.call(Attribute::parse_outer)?;
        let body;
        syn::braced!(body in input);
        while !body.is_empty() {
            items.push(body.parse()?);
        }
        if input.is_empty() {
            return Ok(items);
        }
        input.parse::<Token![else]>()?;
        if input.peek(Token![if]) {
            input.parse::<Token![if]>()?;
        }
    }
}

fn cfg_select_items(input: ParseStream<'_>) -> syn::Result<Vec<Item>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        if input.peek(Token![_]) {
            input.parse::<Token![_]>()?;
        } else {
            input.parse::<Meta>()?;
        }
        input.parse::<Token![=>]>()?;
        let body;
        syn::braced!(body in input);
        while !body.is_empty() {
            items.push(body.parse()?);
        }
        if input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(items)
}
