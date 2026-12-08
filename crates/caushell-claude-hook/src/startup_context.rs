use std::{collections::BTreeMap, ffi::OsString};

use super::*;
use caushell_types::{
    ExecutionFrameObservation, ShellEnvironmentSnapshot, ShellEnvironmentValue, ShellStateSnapshot,
    ShellValueSnapshot, ShellVariableSnapshot,
};

const DIRECTORY: &str = "claude-session-start";
const SCHEMA: u8 = 2;
const MAX_FIELD_BYTES: usize = 4096;
const GIT_ENVIRONMENT_INPUTS: &[&str] = &[
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_TEST_FSMONITOR",
    "GIT_EXTERNAL_DIFF",
    "HOME",
    "XDG_CONFIG_HOME",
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
    git_system_config: Option<String>,
    /// Contains the known contribution of this plugin. Claude's startup hook
    /// does not expose the other plugin directories or later shell setup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bash_path_candidate: Option<String>,
}

impl StartupContext {
    fn valid_for(&self, session: &str, workspace: &Path) -> bool {
        self.schema == SCHEMA
            && self.session_id == session
            && Path::new(&self.workspace_root) == workspace
            && self.uid == effective_uid()
    }

    pub(crate) fn apply_initial_environment(&self, state: &mut ShellStateSnapshot) {
        state.git_system_config.clone_from(&self.git_system_config);
        let Some(environment) = &self.hook_environment else {
            return;
        };
        // SessionStart supplies initial exports; the Bash frame can supply later exports.
        for (name, value) in environment {
            // Bash and Claude Code supply these values when starting a tool.
            if matches!(
                name.as_str(),
                "PWD" | "OLDPWD" | "SHLVL" | "SHELL" | "_" | "BASHOPTS" | "SHELLOPTS"
                    | "IFS" | "GLOBIGNORE"
                    | "COLUMNS" | "LINES" | "AI_AGENT" | "GIT_EDITOR" | "CLAUDE_ENV_FILE"
                    | "CLAUDE_PLUGIN_DATA" | "CLAUDE_PLUGIN_ROOT" | "CLAUDE_PROJECT_DIR"
                    | "CLAUDE_CODE_EXECPATH" | "CLAUDE_EFFORT"
            ) {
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
        for &name in GIT_ENVIRONMENT_INPUTS {
            if !environment.contains_key(name) {
                state.environment.push(ShellEnvironmentSnapshot {
                    name: name.into(),
                    value: ShellEnvironmentValue::Absent,
                });
            }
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
    if let Some(bytes) = read_private_file_optional(&path)? {
        let record: StartupContext = serde_json::from_slice(&bytes)?;
        return Ok(
            if record.valid_for(&input.session_id, &config.workspace_root) {
                "reused"
            } else {
                "unavailable"
            },
        );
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
    };
    write_private_file_atomic(&path, serde_json::to_vec(&record)?)?;
    Ok("captured")
}

#[cfg(test)]
mod tests {
    use super::*;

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
