//! Static Pip configuration discovery and write effects.
use super::*;
use caushell_profile::{
    EnvironmentValueRef, NativeConfigurationSyntax, PipConfiguration, SessionValue,
    ExecutionEnvironment, pip_boolean,
};
use caushell_types::FilesystemObservationSource;

pub(super) fn run(registry: &ProfileRegistry, session: SessionView<'_>, ctx: &mut RunnerContext) {
    let records = graph_backed_execution_resolve_records(ctx);
    let mut updates = Vec::new();
    let mut remaining = 128usize;
    for record in &records {
        let ResolveInvocationArtifactResult::Resolved(original) = record.result() else {
            continue;
        };
        let Some(profile) = registry.lookup(&original.normalized_command_name).profile else {
            continue;
        };
        if profile.native_configuration != Some(NativeConfigurationSyntax::Pip) {
            continue;
        }
        if original.bound.form_id.as_str() == "information"
            || original.bound.form_id.as_str().ends_with("show_help")
        {
            continue;
        }
        let Some(command) = record.command() else {
            continue;
        };
        let cwds = record.cwd_options(&ctx.request().shell_state_before.cwd);
        let cwd = (cwds.len() == 1 && !record.static_input_cwd_unproven())
            .then(|| cwds[0])
            .flatten();
        let mut namespace = NamespaceResolver::new(ctx.filesystem_view());
        let writes = possible_writes_before_operation(
            ctx,
            &records,
            &mut namespace,
            *record,
            true,
        );
        let namespace_writes = possible_writes_before_operation(
            ctx,
            &records,
            &mut namespace,
            *record,
            false,
        );
        let content = |paths: &[&str]| known_content(session, ctx, registry, *record, &records, paths);
        let mut exp = Expansion {
            profile,
            view: ctx.filesystem_view(),
            cwd,
            writes: &writes,
            namespace_writes: &namespace_writes,
            static_content: &content,
            stack: Vec::new(),
            paths: Vec::new(),
            bytes: 0,
            requests: 0,
            request_limit: remaining.min(32),
            byte_limit: 262144,
            tokens: Vec::new(),
            evidence: ToolConfigParseEvidence {
                unresolved_inputs: Vec::new(),
                node_id: record.source_node_id().0.clone(),
                command: original.normalized_command_name.clone(),
                complete: false,
                files: Vec::new(),
                directories: Vec::new(),
                namespace_observations: Vec::new(),
                options: Vec::new(),
                errors: Vec::new(),
            },
        };
        let mut result = record.result().clone();
        if let Err(error) = resolve(&mut exp, *record, &mut result, ctx.request().home.as_deref()) {
            exp.error(error);
        }
        if let Some(bound) = bound_mut(&mut result) {
            for path in &exp.paths {
                attach_file_effects(bound, path.clone());
            }
            if !exp.evidence.errors.is_empty() {
                mark_configuration_pending(bound, "Pip native configuration is incomplete");
            }
        }
        exp.evidence.complete =
            exp.evidence.errors.is_empty() && exp.evidence.unresolved_inputs.is_empty();
        remaining = remaining.saturating_sub(exp.requests);
        updates.push((record.source_node_id().clone(), result, exp.evidence));
        let _ = command;
    }
    for (node, result, evidence) in updates {
        if let Some(target) = ctx.execution_result_mut(&node) {
            *target = result;
        }
        ctx.add_evidence(Evidence {
            rule_id: RuleId::SelectionError,
            summary: if evidence.complete {
                "Pip configuration resolved"
            } else {
                "Pip configuration incomplete"
            }
            .into(),
            kind: EvidenceKind::ToolConfigParse(evidence),
        });
    }
}

fn resolve(
    exp: &mut Expansion<'_>,
    record: ExecutionResolveRecordRef<'_>,
    result: &mut ResolveInvocationArtifactResult,
    request_home: Option<&str>,
) -> Result<(), String> {
    let ResolveInvocationArtifactResult::Resolved(original) = record.result() else {
        return Ok(());
    };
    let bound = &original.bound;
    let command = record.command().ok_or("Pip command origin is missing")?;
    if command.command_name.is_none() {
        return Err("Pip executable spelling is unknown".into());
    }
    if bound.operation_semantics_unresolved
        || original.materialized_projection.shell_expansion_unresolved
    {
        return Err("Pip invocation is incomplete independently of configuration".into());
    }
    let environment = ExecutionEnvironment::for_command(record.bindings(), command);
    let env = |name: &str| -> Result<Option<String>, String> {
        match environment.value(name) {
            EnvironmentValueRef::Absent => Ok(None),
            EnvironmentValueRef::Present(
                SessionValue::ExactScalar(s) | SessionValue::RuntimeProduced { value: s, .. },
            ) if s.len() <= 8192 && !s.contains('\0') => Ok(Some(s.clone())),
            _ => Err(format!("{name} is not observed in the owning Pip frame")),
        }
    };
    for name in [
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONUSERBASE",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "PYTHONPYCACHEPREFIX",
        "PYTHONEXECUTABLE",
        "__PYVENV_LAUNCHER__",
        "PYTHONBREAKPOINT",
        "PIP_PYTHON",
        "PYTHONWARNINGS",
        "PYTHONPLATLIBDIR",
        "PYTHONNOUSERSITE",
        "PYTHONSAFEPATH",
        "PIP_AUTO_COMPLETE",
    ] {
        match env(name) {
            Ok(Some(value)) if !value.is_empty() => {
                exp.error(format!("{name} changes Pip startup"));
            }
            _ => (),
        }
    }

    let mut cli = owned_options(bound);
    let operation = bound
        .subcommand_path
        .first()
        .ok_or("Pip operation is unknown")?;
    let ordinary_show = operation == "show";
    let install = operation == "install";
    let optional_defaults = ordinary_show || install;
    if ordinary_show
        && environment.names().any(|name| {
            pip_loader_control(&name)
                && matches!(environment.value(&name), EnvironmentValueRef::Present(_))
        })
    {
        exp.error("Pip environment changes native loading");
    }
    let rewrite = operation == "config"
        && bound
            .subcommand_path
            .get(1)
            .is_some_and(|v| matches!(v.as_str(), "set" | "unset" | "edit"));
    // Pip also consumes some bootstrap options before subcommand parsing.
    if bound
        .bound_parameters
        .iter()
        .flat_map(|p| &p.values)
        .any(|value| {
            matches!(value,caushell_profile::BoundValue::Argument{text,binding_source,..}
                if text=="--isolated" || matches!(binding_source,caushell_profile::ArgumentBindingSource::FollowingFlag{..}|
                    caushell_profile::ArgumentBindingSource::MatchedModifierFlag{..}) && text==operation)
        })
    {
        return Err("Pip bootstrap argv/option-operand ambiguity is unsupported".into());
    }
    if env("PIP_ISOLATED").ok().flatten().is_some_and(|v| !v.is_empty()) {
        return Err("Pip environment-selected isolated startup is not modeled".into());
    }
    let isolated = cli.contains_key("--isolated");
    if !isolated && !environment.is_complete() {
        configuration_gap(exp, optional_defaults, "Pip environment options are incomplete");
    }
    for name in environment.names() {
        if !isolated
            && name.starts_with("PIP_")
            && !caushell_profile::PIP_CONFIGURATION_ENVIRONMENT.contains(&name.as_str())
            && !matches!(environment.value(&name), EnvironmentValueRef::Absent)
        {
            exp.error(format!("unmodeled or noncanonical Pip environment key {name}"));
        }
    }
    let explicit = match env("PIP_CONFIG_FILE") {
        Ok(path) => path,
        Err(error) => {
            configuration_gap(
                exp,
                optional_defaults
                    && matches!(environment.value("PIP_CONFIG_FILE"), EnvironmentValueRef::Unknown),
                error,
            );
            None
        }
    };
    let disabled = explicit.as_deref() == Some("/dev/null");
    let explicit_path = explicit.as_deref().filter(|p| !p.is_empty() && !disabled);
    let explicit_content = if let Some(p) = explicit_path {
        match observe(exp, p) {
            Ok(file) => file,
            Err(error) => {
                exp.error(error);
                None
            }
        }
    } else {
        None
    };
    let home = match env("HOME") {
        Ok(Some(home)) if absolute(&home).is_ok() => Some(home),
        Ok(None) => match exp.view.execution_account_home() {
            caushell_runner::ExecutionAccountHome::Present(home) => Some(home),
            _ => None,
        },
        _ => None,
    };
    let mut config = PipConfiguration::default();
    let mut global = Vec::new();
    let mut user = Vec::new();
    let load_user = !isolated && explicit_content.is_none();
    if !disabled {
        let unix_defaults = cfg!(target_os = "linux")
            && exp.view.source() == FilesystemObservationSource::CurrentProcess;
        if unix_defaults {
            match unix_global_configuration(&env) {
                Ok(paths) => global = paths,
                Err(error) => configuration_gap(
                    exp,
                    optional_defaults
                        && matches!(environment.value("XDG_CONFIG_DIRS"), EnvironmentValueRef::Unknown),
                    error,
                ),
            }
            global.push("/etc/pip.conf".into());
            if load_user || rewrite {
                match unix_user_configuration(home.as_deref(), &env) {
                    Ok(paths) => user = paths,
                    Err(error) => {
                        let missing_user_snapshot = if home.is_none() {
                            matches!(
                                environment.value("HOME"),
                                EnvironmentValueRef::Unknown | EnvironmentValueRef::Absent
                            )
                        } else {
                            matches!(
                                environment.value("XDG_CONFIG_HOME"),
                                EnvironmentValueRef::Unknown
                            )
                        };
                        configuration_gap(exp, optional_defaults && missing_user_snapshot, error);
                    }
                }
            }
        } else {
            configuration_gap(
                exp,
                optional_defaults,
                "Pip platform configuration locations are unresolved",
            );
        }
        configuration_gap(
            exp,
            optional_defaults,
            "Pip environment configuration location is unresolved",
        );
        for path in global.iter().chain(user.iter().filter(|_| load_user)) {
            match observe(exp, path) {
                Ok(Some(bytes)) => merge_configuration(exp, &mut config, path, &bytes),
                Ok(None) => (),
                Err(error) => exp.error(error),
            }
        }
        if let Some((path, content)) = explicit_path.zip(explicit_content) {
            merge_configuration(exp, &mut config, path, &content);
        }
    }
    for error in &config.errors {
        exp.error(error);
    }
    let mut options = config.effective(operation);
    let install_target = if install {
        options.remove("target")
    } else {
        None
    };
    if !isolated {
        for (key, name) in [
            ("log", "PIP_LOG"),
            ("cache-dir", "PIP_CACHE_DIR"),
            ("disable-pip-version-check", "PIP_DISABLE_PIP_VERSION_CHECK"),
            ("no-cache-dir", "PIP_NO_CACHE_DIR"),
            ("user", "PIP_USER"),
            ("global", "PIP_GLOBAL"),
            ("site", "PIP_SITE"),
            ("editor", "PIP_EDITOR"),
            ("debug", "PIP_DEBUG"),
            ("verbose", "PIP_VERBOSE"),
            ("quiet", "PIP_QUIET"),
        ] {
            match env(name) {
                Ok(Some(value)) if !value.is_empty() => {
                    options.insert(key.into(), value);
                }
                Err(error)
                    if environment.is_complete()
                        || !matches!(environment.value(name), EnvironmentValueRef::Unknown) =>
                {
                    exp.error(error);
                }
                _ => (),
            }
        }
        for name in [
            "PIP_REQUIREMENT",
            "PIP_CERT",
            "PIP_CLIENT_CERT",
            "PIP_PROXY",
            "PIP_KEYRING_PROVIDER",
        ] {
            if env(name).ok().flatten().is_some_and(|v| !v.is_empty()) {
                exp.error(format!("{name} native effects are not yet modeled"));
            }
        }
    }
    if cli.contains_key("--cache-dir") {
        options.remove("no-cache-dir");
    }
    for (flag, value) in &cli {
        if let Some(key) = flag.strip_prefix("--") {
            if matches!(
                key,
                "log"
                    | "cache-dir"
                    | "disable-pip-version-check"
                    | "no-cache-dir"
                    | "user"
                    | "global"
                    | "site"
                    | "editor"
                    | "debug"
                    | "quiet"
                    | "verbose"
            ) {
                options.insert(key.into(), value.clone().unwrap_or_else(|| "true".into()));
            }
        }
    }
    // A deliberately bounded option semantics set. Unsupported effective data
    // never turns a parsed prefix into proof that configuration has no effects.
    for key in options.keys() {
        if !matches!(
            key.as_str(),
            "log"
                | "cache-dir"
                | "disable-pip-version-check"
                | "no-cache-dir"
                | "user"
                | "global"
                | "site"
                | "editor"
                | "debug"
                | "quiet"
                | "verbose"
                | "no-color"
                | "no-input"
                | "timeout"
                | "retries"
                | "format"
                | "local"
                | "all"
                | "files"
                | "editable"
                | "exclude-editable"
                | "include-editable"
                | "not-required"
                | "require-virtualenv"
                | "require-venv"
                | "root-user-action"
        ) {
            exp.error(format!("Pip configuration option {key} is unsupported"));
        }
    }
    if operation == "freeze" {
        exp.error("Pip freeze may dispatch native VCS tools for editable distributions");
    }
    if operation == "config" && bound.subcommand_path.get(1).is_some_and(|v| v == "edit") {
        exp.error("Pip config edit composes a native shell/editor command; that composition is not closed");
    }
    let query = matches!(operation.as_str(), "list" | "show" | "check")
        || operation == "config"
            && bound
                .subcommand_path
                .get(1)
                .is_some_and(|v| matches!(v.as_str(), "list" | "debug" | "get"));
    let mut additions = Vec::new();
    if let Some(path) = options.get("log") {
        match relative(exp, path) {
            Ok(path) => additions.push(path_effect(EffectKind::WritePath, path)),
            Err(error) => exp.error(error),
        }
    }
    let disable_version = bool_option(&options, "disable-pip-version-check")?.unwrap_or(false);
    let version_effect = operation == "list" && !disable_version;
    if (version_effect || !query && operation != "config")
        && !options.contains_key("no-cache-dir")
    {
        let cache = match options.get("cache-dir") {
            Some(path) => Some(path.clone()),
            None => match env("XDG_CACHE_HOME") {
                Ok(Some(dir)) if !dir.is_empty() => Some(join(&dir, "pip")),
                Err(error) => {
                    let unobserved = matches!(environment.value("XDG_CACHE_HOME"), EnvironmentValueRef::Unknown);
                    configuration_gap(exp, unobserved && !environment.is_complete(), error);
                    None
                }
                _ => home
                    .as_deref()
                    .filter(|dir| request_home.is_some_and(|original| original != *dir))
                    .map(|dir| join(dir, ".cache/pip")),
            },
        };
        if let Some(path) = cache {
            if path.trim() != path {
                return Err("whitespace-normalized XDG cache home is unsupported".into());
            }
            additions.push(path_effect(EffectKind::WritePath, relative(exp, &path)?));
        }
    }
    for key in [
        "no-cache-dir",
        "user",
        "global",
        "site",
        "debug",
        "no-color",
        "no-input",
        "local",
        "all",
        "files",
        "editable",
        "exclude-editable",
        "include-editable",
        "not-required",
        "require-virtualenv",
        "require-venv",
    ] {
        bool_option(&options, key)?;
    }
    if rewrite {
        if disabled {
            return Err(
                "Pip configuration modification has no loaded parser under /dev/null".into(),
            );
        }
        match edit_target(&global, &user, &options) {
            Ok(target) => additions.push(path_effect(EffectKind::WritePath, target)),
            Err(error) => exp.error(error),
        }
    }
    if let Some(bound) = bound_mut(result) {
        if install && (isolated || install_target.is_some()) {
            for effect in &mut bound.effects {
                if let EffectTarget::ConfiguredPath(target) = &mut effect.target
                    && target.environment.as_ref().is_some_and(|env| env.name == "PIP_TARGET")
                {
                    if isolated {
                        target.environment = None;
                    }
                    target.default_value = install_target.clone();
                }
            }
        }
        if exp.evidence.errors.is_empty() && (query || rewrite || install) {
            // Native option precedence selects a single effective log/cache
            // value. Replace only the owned option slots we resolved above;
            // shell redirections and other output effects remain independent.
            let slots=bound.bound_parameters.iter().filter(|parameter| {
                !parameter.values.is_empty() && parameter.values.iter().all(|value| {
                    let caushell_profile::BoundValue::Argument{binding_source,..}=value else {return false};
                    use caushell_profile::ArgumentBindingSource as S;
                    matches!(binding_source,S::FollowingFlag{flag_name,..}|S::MatchedModifierFlag{flag_name,..}
                        if flag_name.as_str() == "--log"
                            || flag_name.as_str() == "--cache-dir" && (install || exp.evidence.unresolved_inputs.is_empty()))
                })
            }).map(|p|p.name.clone()).collect::<BTreeSet<_>>();
            bound.effects.retain(|e| {
                !(e.target == EffectTarget::None
                    && matches!(e.kind, EffectKind::LoadConfig | EffectKind::WritePath))
                    && !(e.kind == EffectKind::WritePath
                        && matches!(&e.target,EffectTarget::Slot(slot) if slots.contains(slot)))
            });
            if query && !version_effect {
                bound.effects.retain(|e| {
                    !(e.kind == EffectKind::NetworkEndpoint && e.target == EffectTarget::None)
                });
            }
        }
        for effect in additions {
            if !bound.effects.contains(&effect) {
                bound.effects.push(effect);
            }
        }
    }
    cli.clear();
    Ok(())
}

fn configuration_gap(exp: &mut Expansion<'_>, optional: bool, detail: impl Into<String>) {
    if optional {
        exp.evidence.unresolved_inputs.push(detail.into());
    } else {
        exp.error(detail);
    }
}

fn pip_loader_control(key: &str) -> bool {
    key.starts_with("LD_")
        || key.starts_with("DYLD_")
        || matches!(key, "GCONV_PATH" | "GLIBC_TUNABLES")
}

fn unix_global_configuration(
    env: &impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<Vec<String>, String> {
    let value = env("XDG_CONFIG_DIRS")?
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "/etc/xdg".into());
    value
        .split(':')
        .enumerate()
        .map(|(index, directory)| {
            if index >= 16 {
                return Err("Pip config directory budget exceeded".into());
            }
            checked_config_directory(directory)?;
            Ok(join(directory, "pip/pip.conf"))
        })
        .collect()
}

fn unix_user_configuration(
    home: Option<&str>,
    env: &impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<Vec<String>, String> {
    let home = home.ok_or("Pip user configuration home is unresolved")?;
    let directory = env("XDG_CONFIG_HOME")?
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| join(home, ".config"));
    checked_config_directory(&directory)?;
    Ok(vec![join(home, ".pip/pip.conf"), join(&directory, "pip/pip.conf")])
}

fn checked_config_directory(directory: &str) -> Result<(), String> {
    if directory.trim() != directory {
        return Err("whitespace-normalized Pip config directory is unsupported".into());
    }
    absolute(directory)
}

fn absolute(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.len() > 4096 || path.contains(['\0', '\n', '\r']) {
        return Err("Pip path is not bounded and absolute".into());
    }
    Ok(())
}
fn join(base: &str, leaf: &str) -> String {
    format!("{}/{leaf}", base.trim_end_matches('/'))
}
fn relative(exp: &Expansion<'_>, path: &str) -> Result<String, String> {
    if path.is_empty()
        || path.starts_with('~')
        || path.contains(['\0', '\n', '\r'])
        || path.len() > 4096
    {
        return Err("Pip configured path is invalid or requires unmodeled user expansion".into());
    }
    if path.starts_with('/') {
        Ok(path.into())
    } else {
        exp.cwd
            .map(|cwd| join(cwd, path))
            .ok_or_else(|| "Pip configured path has an unknown cwd".into())
    }
}
fn bool_option(values: &BTreeMap<String, String>, name: &str) -> Result<Option<bool>, String> {
    values
        .get(name)
        .map(|s| pip_boolean(s).ok_or_else(|| format!("Pip boolean {name} is not modeled")))
        .transpose()
}
fn owned_options(bound: &BoundInvocation) -> BTreeMap<String, Option<String>> {
    let mut rows = BTreeMap::new();
    let mut insert = |source: &caushell_profile::ArgumentBindingSource, value: Option<String>| {
        use caushell_profile::ArgumentBindingSource as S;
        if let S::FollowingFlag {
            flag_name,
            flag_span,
        }
        | S::MatchedModifierFlag {
            flag_name,
            flag_span,
            ..
        } = source
        {
            let key = (flag_span.start_byte, flag_name.as_str().to_owned());
            if value.is_some() || !rows.contains_key(&key) {
                rows.insert(key, value);
            }
        }
    };
    for parameter in &bound.bound_parameters {
        for value in &parameter.values {
            if let caushell_profile::BoundValue::Argument {
                text,
                binding_source,
                ..
            } = value
            {
                insert(binding_source, Some(text.clone()));
            }
        }
    }
    for source in bound
        .modifier_parameter_flags
        .iter()
        .chain(&bound.owned_option_flags)
    {
        insert(source, None);
    }
    let mut options = BTreeMap::new();
    for ((_, flag), value) in rows {
        if flag == "--cache-dir" {
            options.remove("--no-cache-dir");
        }
        options.insert(flag, value);
    }
    options
}
fn observe(exp: &mut Expansion<'_>, path: &str) -> Result<Option<Vec<u8>>, String> {
    exp.requests += 1;
    if exp.requests > exp.request_limit || exp.bytes >= exp.byte_limit {
        return Err("Pip configuration observation budget exceeded".into());
    }
    let path = relative(exp, path)?;
    let (read, concrete) = exp.read(&path);
    let source = read.observation.source;
    let trusted = matches!(
        (exp.view.source(), source),
        (
            caushell_types::FilesystemObservationSource::CurrentProcess,
            FileContentSource::CurrentProcess
        ) | (
            caushell_types::FilesystemObservationSource::SuppliedView,
            FileContentSource::SuppliedView
        )
    ) || source == FileContentSource::Graph;
    let status = read.observation.status;
    if status == FileContentStatus::Complete
        && source != FileContentSource::Graph
        && read.observation.identity.is_none()
    {
        return Err("Pip regular-file identity is missing".into());
    }
    let bytes = read
        .complete_bytes(&concrete, MAX_FILE_CONTENT_BYTES)
        .map(<[u8]>::to_vec);
    if exp
        .evidence
        .files
        .iter()
        .any(|old| old.path == read.observation.path && old != &read.observation)
    {
        return Err("Pip configuration identity/content/existence changed during analysis".into());
    }
    exp.evidence.files.push(read.observation);
    if !trusted {
        return Err("Pip configuration did not come from the trusted execution filesystem".into());
    }
    if status == FileContentStatus::Missing {
        return Ok(None);
    }
    exp.paths.push(Some(concrete));
    let bytes = bytes.ok_or_else(|| format!("Pip configuration observation is {status:?}"))?;
    exp.bytes += bytes.len();
    if exp.bytes > exp.byte_limit {
        return Err("Pip configuration byte budget exceeded".into());
    }
    Ok(Some(bytes))
}
fn merge_configuration(
    exp: &mut Expansion<'_>,
    config: &mut PipConfiguration,
    path: &str,
    bytes: &[u8],
) {
    let parsed = PipConfiguration::parse(bytes);
    for (section, values) in &parsed.sections {
        for (key, value) in values {
            exp.evidence.options.push(ToolConfigOptionEvidence {
                path: path.into(),
                line: 0,
                order: exp.evidence.options.len(),
                option: format!("{section}.{key}"),
                argument_sha256: Some(content_sha256(value.as_bytes())),
            });
        }
    }
    config.merge(parsed);
}
fn edit_target(
    global: &[String],
    user: &[String],
    options: &BTreeMap<String, String>,
) -> Result<String, String> {
    let scopes = ["user", "global", "site"]
        .into_iter()
        .filter_map(|k| match bool_option(options, k) {
            Ok(Some(true)) => Some(Ok(k)),
            Err(e) => Some(Err(e)),
            _ => None,
        })
        .collect::<Result<Vec<_>, _>>()?;
    if scopes.len() > 1 {
        return Err("Pip config file selection has conflicting scopes".into());
    }
    match scopes.first().copied() {
        Some("global") => global.last().cloned(),
        Some("user") => user.last().cloned(),
        Some("site") => None,
        _ => return Err("Pip environment configuration location is unresolved".into()),
    }
    .ok_or_else(|| "Pip configuration write location is unresolved".into())
}
fn path_effect(kind: EffectKind, path: String) -> Effect {
    let mut temp = BoundInvocation::new(
        caushell_profile::CommandName::new("pip"),
        caushell_profile::FormId::new("data"),
    );
    attach_file_effects(&mut temp, Some(path));
    let mut effect = temp.effects.remove(0);
    effect.kind = kind;
    effect
}
