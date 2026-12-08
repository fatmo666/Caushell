use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{collections::BTreeMap, ffi::OsString};

use super::*;
use caushell_types::{
    ExecutionFrameObservation, ShellEnvironmentSnapshot, ShellEnvironmentValue, ShellStateSnapshot,
    ShellValueSnapshot, ShellVariableSnapshot,
};

const DIRECTORY: &str = "claude-session-start";
const SCHEMA: u8 = 2;
const MAX_FIELD_BYTES: usize = 4096;
const MAX_ENV_SCRIPT_BYTES: u64 = 65_536;
const BASH_TOOL_ENVIRONMENT: &[&str] = &[
    "PATH", "TMPDIR", "PWD", "OLDPWD", "SHLVL", "SHELL", "_", "BASHOPTS", "SHELLOPTS",
    "IFS", "GLOBIGNORE", "COLUMNS", "LINES", "AI_AGENT", "GIT_EDITOR", "CLAUDE_ENV_FILE",
    "CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PROJECT_DIR", "CLAUDE_CODE_EXECPATH",
    "CLAUDE_EFFORT",
];

#[derive(Deserialize)]
struct SessionStartInput {
    hook_event_name: String,
    session_id: String,
    cwd: String,
    source: String,
}

/// Observations made by the startup hook. The Bash tool's execution frame has
/// its own provenance and is never populated from this record.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct StartupContext {
    schema: u8,
    session_id: String,
    workspace_root: String,
    uid: u32,
    start_source: String,
    initial_cwd: String,
    os: String,
    arch: String,
    pub(crate) os_home: Option<String>,
    hook_path: ShellEnvironmentValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook_environment: Option<BTreeMap<String, ShellEnvironmentValue>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_env_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bash_startup_exports: Option<BashStartupExports>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_system_config: Option<String>,
    /// Contains the known contribution of this plugin. Claude's startup hook
    /// does not expose the other plugin directories or later shell setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bash_path_candidate: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", content = "values", rename_all = "snake_case")]
enum BashStartupExports {
    Literal(BTreeMap<String, ShellEnvironmentValue>),
    Unavailable,
}

impl StartupContext {
    fn valid_for(&self, session: &str, workspace: &Path) -> bool {
        self.schema == SCHEMA
            && self.session_id == session
            && Path::new(&self.workspace_root) == workspace
            && self.uid == effective_uid()
    }

    fn pending_environment_dir(&self) -> Option<&Path> {
        if self.bash_startup_exports.is_some() {
            return None;
        }
        self.session_env_dir.as_deref()
    }

    pub(crate) fn apply_initial_environment(&self, state: &mut ShellStateSnapshot) {
        let Some(environment) = &self.hook_environment else {
            return;
        };
        let exports = match &self.bash_startup_exports {
            Some(BashStartupExports::Literal(values)) => Some(values),
            _ => None,
        };
        if exports.is_some_and(|values| !values.contains_key("PATH")) {
            state.git_system_config.clone_from(&self.git_system_config);
        }
        let inherited = environment
            .iter()
            .filter(|(name, _)| !exports.is_some_and(|values| values.contains_key(*name)))
            .map(|(name, value)| {
                let value = if exports.is_some() { value } else { &ShellEnvironmentValue::Unknown };
                (name, value)
            });
        for (name, value) in inherited.chain(exports.into_iter().flatten()) {
            if BASH_TOOL_ENVIRONMENT.contains(&name.as_str()) {
                continue;
            }
            state.environment.push(ShellEnvironmentSnapshot {
                name: name.clone(),
                value: value.clone(),
            });
            if let ShellEnvironmentValue::Present { value } = value {
                state.variables.push(ShellVariableSnapshot {
                    name: name.clone(),
                    value: ShellValueSnapshot::exact_scalar(value.clone()),
                    exported: true,
                });
            }
        }
        for &name in BASH_TOOL_ENVIRONMENT {
            state.environment.push(ShellEnvironmentSnapshot {
                name: name.into(),
                value: ShellEnvironmentValue::Unknown,
            });
        }
    }

    /// Compare with the current executor observation, after the runtime has
    /// accepted its binding. Never infer a subsequent request's PATH from it.
    pub(crate) fn path_status(&self, frame: Option<&ExecutionFrameObservation>) -> &'static str {
        let Some(candidate) = self.bash_path_candidate.as_deref() else {
            return "unavailable";
        };
        match frame
            .and_then(|frame| frame.environment.iter().find(|entry| entry.name == "PATH"))
            .map(|entry| &entry.value)
        {
            Some(ShellEnvironmentValue::Present { value }) if value == candidate => {
                "matches_executor"
            }
            Some(ShellEnvironmentValue::Present { .. } | ShellEnvironmentValue::Absent) => {
                "differs_from_executor"
            }
            Some(ShellEnvironmentValue::Unknown) | None => "unverified",
        }
    }
}

fn is_session_start_file(name: &str) -> bool {
    name.strip_prefix("sessionstart-hook-")
        .and_then(|suffix| suffix.strip_suffix(".sh"))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

fn session_env_directory() -> Option<PathBuf> {
    let hook_file = env_path("CLAUDE_ENV_FILE")?;
    let config_dir = env_path("CLAUDE_CONFIG_DIR")
        .or_else(|| env_path("HOME").map(|home| home.join(".claude")))?;
    let directory = hook_file.parent()?;
    (hook_file.is_absolute()
        && is_session_start_file(hook_file.file_name()?.to_str()?)
        && directory.parent()? == config_dir.join("session-env"))
    .then(|| directory.to_owned())
}

fn read_startup_exports(
    directory: &Path,
    workspace: &Path,
) -> Option<BTreeMap<String, ShellEnvironmentValue>> {
    let owned = |metadata: &fs::Metadata| metadata.uid() == effective_uid() && metadata.mode() & 0o022 == 0;
    for path in [directory.parent()?, directory] {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(BTreeMap::new()),
            Err(_) => return None,
        };
        if !metadata.is_dir() || !owned(&metadata) {
            return None;
        }
    }
    if fs::canonicalize(directory).ok()?.starts_with(fs::canonicalize(workspace).ok()?) {
        return None;
    }
    let mut exports = BTreeMap::new();
    for entry in fs::read_dir(directory).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_str()?;
        if !name.ends_with(".sh") {
            continue;
        }
        if !is_session_start_file(name) {
            return None;
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(entry.path())
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || !owned(&metadata) {
            return None;
        }
        let mut source = String::new();
        if file
            .take(MAX_ENV_SCRIPT_BYTES + 1)
            .read_to_string(&mut source)
            .ok()? as u64
            > MAX_ENV_SCRIPT_BYTES
        {
            return None;
        }
        for (name, value) in caushell_parse::parse_literal_exports(&source)? {
            let value = if value.len() <= MAX_FIELD_BYTES {
                ShellEnvironmentValue::Present { value }
            } else {
                ShellEnvironmentValue::Unknown
            };
            exports
                .entry(name)
                .and_modify(|current| {
                    if *current != value {
                        *current = ShellEnvironmentValue::Unknown;
                    }
                })
                .or_insert(value);
        }
    }
    Some(exports)
}

fn bash_path_candidate(
    hook_path: &ShellEnvironmentValue,
    plugin_root: Option<&Path>,
) -> Option<String> {
    let ShellEnvironmentValue::Present { value } = hook_path else {
        return None;
    };
    if value.is_empty() {
        return None;
    }
    let plugin_bin = plugin_root.filter(|root| root.is_absolute())?.join("bin");
    if !plugin_bin.is_dir() {
        return None;
    }
    let path = env::join_paths(env::split_paths(value).chain(std::iter::once(plugin_bin)))
        .ok()?
        .into_string()
        .ok()?;
    (path.len() <= MAX_FIELD_BYTES).then_some(path)
}

fn collect_environment(
    entries: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<BTreeMap<String, ShellEnvironmentValue>> {
    entries
        .into_iter()
        .map(|(name, value)| {
            let name = name.into_string().ok()?;
            let value = match value.into_string() {
                Ok(value) => ShellEnvironmentValue::Present { value },
                Err(_) => ShellEnvironmentValue::Unknown,
            };
            Some((name, value))
        })
        .collect()
}

fn record_path(store: &Path, session: &str) -> PathBuf {
    let hash = format!("{:x}", Sha256::digest(session.as_bytes()));
    store.join(DIRECTORY).join(format!("{hash}-v{SCHEMA}.json"))
}

pub(crate) fn read(
    store: &Path,
    session: &str,
    workspace: &Path,
) -> Result<Option<StartupContext>, HookError> {
    let Some(bytes) = read_private_file_optional(&record_path(store, session))? else {
        return Ok(None);
    };
    let record: StartupContext = serde_json::from_slice(&bytes)?;
    Ok(record.valid_for(session, workspace).then_some(record))
}

pub(crate) fn read_for_bash(
    store: &Path,
    session: &str,
    workspace: &Path,
) -> Result<(Option<StartupContext>, &'static str), HookError> {
    let Some(mut record) = read(store, session, workspace)? else {
        return Ok((None, "unavailable"));
    };
    if record.pending_environment_dir().is_some() {
        let _lock = acquire_exclusive_lock(&store.join(DIRECTORY).join("capture.lock"))?;
        let Some(latest) = read(store, session, workspace)? else {
            return Ok((None, "unavailable"));
        };
        record = latest;
        if let Some(directory) = record.pending_environment_dir() {
            let exports = match read_startup_exports(directory, workspace) {
                Some(values) => BashStartupExports::Literal(values),
                None => BashStartupExports::Unavailable,
            };
            let status = if matches!(exports, BashStartupExports::Literal(_)) {
                "read"
            } else {
                "unavailable"
            };
            record.bash_startup_exports = Some(exports);
            write_private_file_atomic(&record_path(store, session), serde_json::to_vec(&record)?)?;
            return Ok((Some(record), status));
        }
    }
    let status = match &record.bash_startup_exports {
        Some(BashStartupExports::Literal(_)) => "reused",
        _ => "unavailable",
    };
    Ok((Some(record), status))
}

pub(crate) fn remove(store: &Path, session: &str, workspace: &Path) -> Result<(), HookError> {
    let directory = store.join(DIRECTORY);
    if !has_real_session_id(session) || !directory.is_dir() {
        return Ok(());
    }
    let _lock = acquire_exclusive_lock(&directory.join("capture.lock"))?;
    if read(store, session, workspace)?.is_some() {
        remove_private_file_if_exists(&record_path(store, session))?;
    }
    Ok(())
}

pub(crate) fn capture(
    config: &HookConfig,
    payload: &str,
    plugin_root: Option<&Path>,
) -> Result<&'static str, HookError> {
    let Ok(input) = serde_json::from_str::<SessionStartInput>(payload) else {
        return Ok("unavailable");
    };
    if input.hook_event_name != "SessionStart"
        || !has_real_session_id(&input.session_id)
        || input.session_id.len() > MAX_FIELD_BYTES
        || input.cwd.len() > MAX_FIELD_BYTES
        || !Path::new(&input.cwd).is_absolute()
        || !matches!(
            input.source.as_str(),
            "startup" | "resume" | "clear" | "compact" | "fork"
        )
    {
        return Ok("unavailable");
    }
    let store = &config.store_root;
    let directory = store.join(DIRECTORY);
    ensure_private_directory_tree(store, &directory)?;
    let _lock = acquire_exclusive_lock(&directory.join("capture.lock"))?;
    let path = record_path(store, &input.session_id);
    let session_env_dir = session_env_directory();
    if let Some(bytes) = read_private_file_optional(&path)? {
        let record: StartupContext = serde_json::from_slice(&bytes)?;
        if !record.valid_for(&input.session_id, &config.workspace_root) {
            return Ok("unavailable");
        }
        if input.source == "compact" || record.session_env_dir == session_env_dir {
            return Ok("reused");
        }
    }
    if input.source == "compact" {
        return Ok("unavailable");
    }
    let Some(mut hook_environment) = collect_environment(env::vars_os()) else {
        return Ok("unavailable");
    };
    let hook_path = match hook_environment.remove("PATH") {
        Some(ShellEnvironmentValue::Present { value }) if value.len() > MAX_FIELD_BYTES => {
            ShellEnvironmentValue::Unknown
        }
        Some(value) => value,
        None => ShellEnvironmentValue::Absent,
    };
    let record = StartupContext {
        schema: SCHEMA,
        session_id: input.session_id,
        workspace_root: path_string(&config.workspace_root),
        uid: effective_uid(),
        start_source: input.source,
        initial_cwd: input.cwd,
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        os_home: resolve_os_home_dir()
            .filter(|home| home.len() <= MAX_FIELD_BYTES && Path::new(home).is_absolute()),
        bash_path_candidate: bash_path_candidate(&hook_path, plugin_root),
        git_system_config: git_system_config::observe(&config.workspace_root),
        hook_path,
        hook_environment: Some(hook_environment),
        session_env_dir,
        bash_startup_exports: None,
    };
    write_private_file_atomic(&path, serde_json::to_vec(&record)?)?;
    Ok("captured")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bash_reads_startup_exports_and_later_checks_reuse_them() {
        let root = env::temp_dir().join(format!("caushell-startup-exports-{}", std::process::id()));
        let workspace = root.join("workspace");
        let directory = root.join("session-env/session");
        let store = root.join("store");
        let session = "startup-exports-test";
        fs::create_dir_all(&workspace).unwrap();
        fs::create_dir_all(&directory).unwrap();
        ensure_private_directory(&store).unwrap();
        ensure_private_directory_tree(&store, &store.join(DIRECTORY)).unwrap();
        let initial = StartupContext {
            schema: SCHEMA,
            session_id: session.into(),
            workspace_root: path_string(&workspace),
            uid: effective_uid(),
            start_source: "startup".into(),
            initial_cwd: path_string(&workspace),
            os: env::consts::OS.into(),
            arch: env::consts::ARCH.into(),
            os_home: None,
            hook_path: ShellEnvironmentValue::Unknown,
            hook_environment: Some(BTreeMap::new()),
            session_env_dir: Some(directory.clone()),
            bash_startup_exports: None,
            git_system_config: None,
            bash_path_candidate: None,
        };
        let path = record_path(&store, session);
        write_private_file_atomic(&path, serde_json::to_vec(&initial).unwrap()).unwrap();

        let script = directory.join("sessionstart-hook-0.sh");
        fs::write(&script, "export PROBE_DIR='/first value'\n").unwrap();
        let (record, status) = read_for_bash(&store, session, &workspace).unwrap();
        assert_eq!(status, "read");
        let mut state = ShellStateSnapshot::new(path_string(&workspace));
        record.unwrap().apply_initial_environment(&mut state);
        let expected = ShellEnvironmentSnapshot {
            name: "PROBE_DIR".into(),
            value: ShellEnvironmentValue::Present { value: "/first value".into() },
        };
        assert!(state.environment.contains(&expected));

        fs::remove_file(script).unwrap();
        let (record, status) = read_for_bash(&store, session, &workspace).unwrap();
        assert_eq!(status, "reused");
        let mut state = ShellStateSnapshot::new(path_string(&workspace));
        record.unwrap().apply_initial_environment(&mut state);
        assert!(state.environment.contains(&expected));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn candidate_preserves_search_order_and_does_not_invent_missing_path() {
        let root = env::temp_dir().join(format!("caushell-path-candidate-{}", std::process::id()));
        let bin = root.join("bin");
        let hook_entries = [
            PathBuf::from("/local"),
            PathBuf::new(),
            PathBuf::from("/local"),
        ];
        let value = env::join_paths(&hook_entries)
            .unwrap()
            .into_string()
            .unwrap();
        let hook_path = ShellEnvironmentValue::Present { value };
        assert_eq!(bash_path_candidate(&hook_path, Some(&root)), None);
        fs::create_dir_all(&bin).unwrap();
        let appended = bash_path_candidate(&hook_path, Some(&root)).unwrap();
        let expected = hook_entries
            .into_iter()
            .chain(std::iter::once(bin))
            .collect::<Vec<_>>();
        assert_eq!(env::split_paths(&appended).collect::<Vec<_>>(), expected);
        assert_eq!(bash_path_candidate(&hook_path, None), None);
        assert_eq!(
            bash_path_candidate(&ShellEnvironmentValue::Unknown, Some(&root)),
            None
        );
        assert_eq!(
            bash_path_candidate(&ShellEnvironmentValue::Absent, Some(&root)),
            None
        );
        fs::remove_dir_all(root).unwrap();
    }
}
