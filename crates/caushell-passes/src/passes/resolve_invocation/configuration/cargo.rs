use std::{
    collections::{BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

use caushell_profile::{
    BoundInvocation, Effect, EffectKind, EffectTarget, ExecutionEnvironment, PathAccessKind,
    PathPurpose, ToolConventionPathTarget, mark_configuration_pending,
};
use caushell_runner::{MAX_SOURCE_FILE_BYTES, RunnerContext};
use caushell_types::{
    DirectoryEntry, DirectoryEntryKind, DirectoryReadLimits, FilesystemEntry, PathNamespaceEffect,
};
use syn::{Attribute, Expr, Item, Lit, Meta, Token, ext::IdentExt, parse::ParseStream};
use toml::{Table, Value};

use super::{ConfigurationFiles, existing_path};
use crate::path::{normalize_shell_path, shell_pattern_matches_path};
use crate::support::PathMutationFilter;

pub(super) fn resolve(
    cwd: Option<&str>,
    environment: &ExecutionEnvironment<'_>,
    files: &mut ConfigurationFiles<'_>,
    directory_unchanged: &dyn Fn(&[&str], &PathMutationFilter<'_>) -> bool,
    ctx: &mut RunnerContext,
    bound: &mut BoundInvocation,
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
    let mut discovery = FormatterSources {
        files,
        directory_unchanged,
        ctx,
        environment,
        plain_config_dirs: BTreeSet::new(),
        sources: BTreeSet::new(),
        visited: BTreeSet::new(),
        unresolved_source: None,
    };
    if let Err(detail) = discovery.find_project(cwd) {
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
}

impl FormatterSources<'_, '_, '_> {
    fn find_project(&mut self, cwd: Option<&str>) -> DiscoveryResult<()> {
        let cwd = Path::new(cwd.ok_or(MANIFEST_UNRESOLVED)?);
        let mut root_manifest = None;
        for parent in cwd.ancestors() {
            let path = parent.join(MANIFEST);
            if let Some(document) = self.read_manifest(&path)? {
                root_manifest = Some((parent, document));
                break;
            }
        }
        let (root, (root_manifest, document)) = root_manifest.ok_or(MANIFEST_UNRESOLVED)?;
        let workspace = document.get("workspace").and_then(Value::as_table);
        self.package_targets(
            root_manifest.parent().ok_or(MANIFEST_UNRESOLVED)?,
            &document,
        )?;
        let Some(workspace) = workspace else {
            return Ok(());
        };

        let exclusions = string_list(workspace, "exclude")?;
        let mut pending = VecDeque::new();
        for member in string_list(workspace, "members")? {
            for path in self.members(root, member)? {
                pending.push_back(path.join(MANIFEST));
            }
        }
        enqueue_local_dependencies(root, root, &document, workspace, &mut pending)?;

        let mut seen = BTreeSet::from([root_manifest]);
        while let Some(path) = pending.pop_front() {
            let parent = path.parent().ok_or(MANIFEST_UNRESOLVED)?;
            let relative = parent.strip_prefix(root).unwrap_or(parent);
            if exclusions.iter().any(|pattern| {
                shell_pattern_matches_path(pattern, relative.to_str().unwrap_or_default())
            }) {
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
            enqueue_local_dependencies(root, parent, &document, workspace, &mut pending)?;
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
        self.source(&path, None)
    }

    // Cargo canonicalizes root targets. Rustfmt resolves modules from their source paths.
    fn source(&mut self, path: &Path, module: Option<&str>) -> DiscoveryResult<()> {
        let result = self.load_source(path, module);
        if result.is_err() && self.unresolved_source.is_none() {
            self.unresolved_source = path.to_str().map(str::to_owned);
        }
        result
    }

    fn load_source(&mut self, path: &Path, module: Option<&str>) -> DiscoveryResult<()> {
        let Some(file) = self
            .files
            .find(path_text(path)?)
            .map_err(|_| SOURCE_UNRESOLVED)?
        else {
            return Ok(());
        };
        if !file.is_regular(self.files.view) {
            return Ok(());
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
            return Ok(());
        }
        self.sources.insert(path_text(path)?.to_owned());
        if self.visited.len() > 4096 {
            return Err("cargo fmt source inspection limit reached");
        }
        let ast = file
            .with_text_limited(self.files.view, MAX_SOURCE_FILE_BYTES, syn::parse_file)
            .ok_or("cargo fmt could not read Rust source")?
            .map_err(|_| "cargo fmt could not parse Rust source")?;
        self.modules(&ast.items, parent, &module_dir)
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
                        self.source(&module_dir.join(format!("{ident}.rs")), Some(&ident))?;
                        self.source(&module_dir.join(&ident).join("mod.rs"), Some(&ident))?;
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

fn enqueue_local_dependencies(
    root: &Path,
    directory: &Path,
    document: &Table,
    workspace: &Table,
    pending: &mut VecDeque<PathBuf>,
) -> DiscoveryResult<()> {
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
                    let path = base.join(path);
                    if Path::new(&normalize_shell_path(path_text(&path)?)).starts_with(root) {
                        pending.push_back(path.join(MANIFEST));
                    }
                }
            }
        }
    }
    Ok(())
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
