use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

use caushell_types::{
    ClaudeSessionRequest, ClaudeStartupEnvironment, ClaudeStartupStatus, RuntimeCheckRequest,
    SessionId, ShellEnvironmentSnapshot, ShellEnvironmentValue, ShellKind,
    ShellRuntimeCapabilities, ShellStateKnowledge, ShellValueSnapshot, ShellVariableSnapshot,
};

const MAX_FIELD_BYTES: usize = 4096;
const MAX_ENV_SCRIPT_BYTES: u64 = 65_536;
const BASH_TOOL_ENVIRONMENT: &[&str] = &[
    "PATH",
    "TMPDIR",
    "OLDPWD",
    "SHLVL",
    "SHELL",
    "_",
    "BASHOPTS",
    "SHELLOPTS",
    "IFS",
    "GLOBIGNORE",
    "COLUMNS",
    "LINES",
    "AI_AGENT",
    "GIT_EDITOR",
    "CLAUDE_ENV_FILE",
    "CLAUDE_PLUGIN_DATA",
    "CLAUDE_PLUGIN_ROOT",
    "CLAUDE_PROJECT_DIR",
    "CLAUDE_CODE_EXECPATH",
    "CLAUDE_EFFORT",
];

struct ClaudeStartupContext {
    workspace_root: String,
    startup: ClaudeStartupEnvironment,
    exports: Option<BashStartupExports>,
}

enum BashStartupExports {
    Literal(BTreeMap<String, ShellEnvironmentValue>),
    Unavailable,
}

#[derive(Default)]
pub(crate) struct ClaudeStartupContexts {
    sessions: BTreeMap<SessionId, ClaudeStartupContext>,
}

impl ClaudeStartupContexts {
    pub(crate) fn update(&mut self, request: ClaudeSessionRequest) -> ClaudeStartupStatus {
        match request {
            ClaudeSessionRequest::Reuse {
                session_id,
                workspace_root,
                session_env_dir,
            } => match self.sessions.get(&session_id) {
                Some(existing) if existing.workspace_root != workspace_root => {
                    ClaudeStartupStatus::Unavailable
                }
                Some(existing) if existing.startup.session_env_dir == session_env_dir => {
                    ClaudeStartupStatus::Reused
                }
                _ => ClaudeStartupStatus::CaptureNeeded,
            },
            ClaudeSessionRequest::Start {
                session_id,
                workspace_root,
                startup,
            } => {
                if let Some(existing) = self.sessions.get(&session_id) {
                    if existing.workspace_root != workspace_root {
                        return ClaudeStartupStatus::Unavailable;
                    }
                    if startup.as_ref().is_none_or(|startup| {
                        startup.session_env_dir == existing.startup.session_env_dir
                    }) {
                        return ClaudeStartupStatus::Reused;
                    }
                }
                let Some(startup) = startup else {
                    return ClaudeStartupStatus::Unavailable;
                };
                self.sessions.insert(
                    session_id,
                    ClaudeStartupContext {
                        workspace_root,
                        startup,
                        exports: None,
                    },
                );
                ClaudeStartupStatus::Captured
            }
            ClaudeSessionRequest::End {
                session_id,
                workspace_root,
            } => {
                if self
                    .sessions
                    .get(&session_id)
                    .is_some_and(|context| context.workspace_root == workspace_root)
                {
                    self.sessions.remove(&session_id);
                }
                ClaudeStartupStatus::Unavailable
            }
        }
    }

    pub(crate) fn apply(
        &mut self,
        request: &mut RuntimeCheckRequest,
    ) -> Option<ClaudeStartupStatus> {
        if request.shell_kind != ShellKind::Bash
            || request.runtime.shell_runtime_capabilities
                != ShellRuntimeCapabilities::cwd_persistent()
        {
            return None;
        }
        let context = self.sessions.get_mut(&request.session_id)?;
        if request.workspace_root.as_deref() != Some(context.workspace_root.as_str()) {
            return None;
        }
        Some(context.apply(request))
    }
}

impl ClaudeStartupContext {
    fn apply(&mut self, request: &mut RuntimeCheckRequest) -> ClaudeStartupStatus {
        let status = match (&self.exports, &self.startup.session_env_dir) {
            (Some(BashStartupExports::Literal(_)), _) => ClaudeStartupStatus::Reused,
            (None, Some(directory)) => {
                let (exports, status) =
                    match read_startup_exports(directory, Path::new(&self.workspace_root)) {
                        Some(values) => (
                            BashStartupExports::Literal(values),
                            ClaudeStartupStatus::Read,
                        ),
                        None => (
                            BashStartupExports::Unavailable,
                            ClaudeStartupStatus::Unavailable,
                        ),
                    };
                self.exports = Some(exports);
                status
            }
            _ => ClaudeStartupStatus::Unavailable,
        };

        request.home.clone_from(&self.startup.home);
        let state = &mut request.shell_state_before;
        let exports = match &self.exports {
            Some(BashStartupExports::Literal(values)) => Some(values),
            _ => None,
        };
        if exports.is_some() && state.observability.variables.is_unknown() {
            state.observability.variables = ShellStateKnowledge::ExportedOnly;
        }
        if exports.is_some_and(|values| !values.contains_key("PATH")) {
            state
                .git_system_config
                .clone_from(&self.startup.git_system_config);
        }
        let inherited = self
            .startup
            .environment
            .iter()
            .filter(|(name, _)| name.as_str() != "PWD")
            .filter(|(name, _)| !exports.is_some_and(|values| values.contains_key(*name)))
            .map(|(name, value)| {
                let value = if exports.is_some() {
                    value
                } else {
                    &ShellEnvironmentValue::Unknown
                };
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
        status
    }
}

fn is_session_start_file(name: &str) -> bool {
    name.strip_prefix("sessionstart-hook-")
        .and_then(|suffix| suffix.strip_suffix(".sh"))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
}

pub fn claude_session_env_directory(hook_file: &Path, config_dir: &Path) -> Option<PathBuf> {
    let directory = hook_file.parent()?;
    (hook_file.is_absolute()
        && is_session_start_file(hook_file.file_name()?.to_str()?)
        && directory.parent()? == config_dir.join("session-env"))
    .then(|| directory.to_owned())
}

#[cfg(unix)]
fn read_startup_exports(
    directory: &Path,
    workspace: &Path,
) -> Option<BTreeMap<String, ShellEnvironmentValue>> {
    let uid = unsafe { libc::geteuid() };
    let owned = |metadata: &fs::Metadata| metadata.uid() == uid && metadata.mode() & 0o022 == 0;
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
    if fs::canonicalize(directory)
        .ok()?
        .starts_with(fs::canonicalize(workspace).ok()?)
    {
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

#[cfg(not(unix))]
fn read_startup_exports(_: &Path, _: &Path) -> Option<BTreeMap<String, ShellEnvironmentValue>> {
    None
}
