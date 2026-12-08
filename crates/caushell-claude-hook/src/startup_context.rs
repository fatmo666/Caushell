use std::{collections::BTreeMap, ffi::OsString};

use super::*;
use caushell_types::{
    ClaudeSessionRequest, ClaudeStartupEnvironment, ClaudeStartupStatus, ShellEnvironmentValue,
};

const MAX_FIELD_BYTES: usize = 4096;

#[derive(Deserialize)]
struct SessionStartInput {
    hook_event_name: String,
    session_id: String,
    cwd: String,
    source: String,
}

fn session_env_directory() -> Option<PathBuf> {
    let hook_file = env_path("CLAUDE_ENV_FILE")?;
    let config_dir = env_path("CLAUDE_CONFIG_DIR")
        .or_else(|| env_path("HOME").map(|home| home.join(".claude")))?;
    caushell::claude_session_env_directory(&hook_file, &config_dir)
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

pub(crate) fn capture(
    config: &HookConfig,
    socket_path: &Path,
    payload: &str,
) -> Option<ClaudeStartupStatus> {
    let input = serde_json::from_str::<SessionStartInput>(payload).ok()?;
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
        return None;
    }
    let session_id = SessionId::new(input.session_id);
    let workspace_root = path_string(&config.workspace_root);
    let startup = if input.source == "compact" {
        None
    } else {
        let session_env_dir = session_env_directory();
        let status = update_claude_session_unix_socket(
            socket_path,
            ClaudeSessionRequest::Reuse {
                session_id: session_id.clone(),
                workspace_root: workspace_root.clone(),
                session_env_dir: session_env_dir.clone(),
            },
        )
        .ok()?;
        if status != ClaudeStartupStatus::CaptureNeeded {
            return Some(status);
        }
        let mut environment = collect_environment(env::vars_os())?;
        environment.remove("PATH");
        Some(ClaudeStartupEnvironment {
            environment,
            session_env_dir,
            home: resolve_os_home_dir()
                .filter(|home| home.len() <= MAX_FIELD_BYTES && Path::new(home).is_absolute()),
            git_system_config: git_system_config::observe(&config.workspace_root),
        })
    };
    update_claude_session_unix_socket(
        socket_path,
        ClaudeSessionRequest::Start {
            session_id,
            workspace_root,
            startup,
        },
    )
    .ok()
}
