use std::collections::BTreeMap;
use std::ffi::OsString;

use super::*;
use caushell_runtime_security::write_private_file_atomic_new;
use caushell_types::{
    ExecutionFilesystemIdentity, GitStartupObservation, ShellEnvironmentSnapshot,
    ShellEnvironmentValue, ShellPathnameSnapshot, ShellStateKnowledge, ShellStateSnapshot,
    ShellValueSnapshot, ShellVariableSnapshot,
};

const SCRIPT: &str = include_str!("capture-first-bash.bash");
const DIRECTORY: &str = "claude-first-bash";
const SCHEMA: u8 = 2;
const MAX_RECORD_BYTES: u64 = 65_536;
const MAX_FIELD_BYTES: usize = 4_096;
const DEFAULT_IFS: &str = " \t\n";
const SHELL_VALUES: [&str; 9] = [
    "PATH",
    "HOME",
    "TMPDIR",
    "IFS",
    "GLOBIGNORE",
    "LANG",
    "LC_ALL",
    "LC_COLLATE",
    "LC_CTYPE",
];
const OPTIONS: [&str; 8] = [
    "noglob",
    "nullglob",
    "failglob",
    "dotglob",
    "nocaseglob",
    "globstar",
    "extglob",
    "globskipdots",
];

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    schema: u8,
    session_id: String,
    claude_pid: u32,
    process_start: u64,
    bash_pid: u32,
    child_environment: BTreeMap<String, ShellEnvironmentValue>,
    shell_variables: BTreeMap<String, ShellEnvironmentValue>,
    glob_options: BTreeMap<String, Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_startup: Option<GitStartupObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filesystem_identity: Option<ExecutionFilesystemIdentity>,
}

impl Observation {
    pub(crate) fn apply(&self, state: &mut ShellStateSnapshot) {
        state.observability.variables = ShellStateKnowledge::ExportedOnly;
        state.environment = self
            .child_environment
            .iter()
            .map(|(name, value)| ShellEnvironmentSnapshot {
                name: name.clone(),
                // Bash sets this export to the executable it is starting.
                value: if name == "_" {
                    ShellEnvironmentValue::Unknown
                } else {
                    value.clone()
                },
            })
            .collect();
        state.variables = state
            .environment
            .iter()
            .filter_map(|entry| observed_variable(&entry.name, &entry.value, true))
            .collect();
        // Use Bash defaults for omitted fields.
        let mut scalars = self.shell_variables.clone();
        scalars
            .entry("IFS".to_owned())
            .or_insert_with(|| ShellEnvironmentValue::Present {
                value: DEFAULT_IFS.to_owned(),
            });
        scalars
            .entry("GLOBIGNORE".to_owned())
            .or_insert(ShellEnvironmentValue::Absent);
        state.variables.extend(
            scalars
                .iter()
                .filter(|(name, _)| !self.child_environment.contains_key(*name))
                .filter_map(|(name, value)| observed_variable(name, value, false)),
        );
        state.pathname = self.pathname();
        state.git_startup = self.git_startup.clone();
        state.filesystem_identity = self.filesystem_identity.clone();
    }

    fn pathname(&self) -> Option<ShellPathnameSnapshot> {
        let option = |name| self.glob_options.get(name).copied().flatten();
        let variable = |name| {
            self.shell_variables
                .get(name)
                .cloned()
                .unwrap_or(ShellEnvironmentValue::Unknown)
        };
        Some(ShellPathnameSnapshot {
            noglob: self
                .glob_options
                .get("noglob")
                .copied()
                .unwrap_or(Some(false))?,
            nullglob: option("nullglob")?,
            failglob: option("failglob")?,
            dotglob: option("dotglob")?,
            nocaseglob: option("nocaseglob")?,
            globstar: option("globstar")?,
            extglob: option("extglob")?,
            globskipdots: option("globskipdots")?,
            globignore: self
                .shell_variables
                .get("GLOBIGNORE")
                .cloned()
                .unwrap_or(ShellEnvironmentValue::Absent),
            lc_all: variable("LC_ALL"),
            lc_collate: variable("LC_COLLATE"),
            lc_ctype: variable("LC_CTYPE"),
            lang: variable("LANG"),
        })
    }
}

fn observed_variable(
    name: &str,
    value: &ShellEnvironmentValue,
    exported: bool,
) -> Option<ShellVariableSnapshot> {
    let value = match value {
        ShellEnvironmentValue::Present { value } => ShellValueSnapshot::exact_scalar(value),
        ShellEnvironmentValue::Unknown => {
            ShellValueSnapshot::opaque_dynamic("unobserved shell value")
        }
        ShellEnvironmentValue::Absent => return None,
    };
    Some(ShellVariableSnapshot::new(name, value, exported))
}

pub(crate) fn collect_environment(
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

fn native_process() -> Option<(u32, u64)> {
    let pid = env::var("CLAUDE_PID")
        .ok()?
        .parse::<std::num::NonZeroU32>()
        .ok()?
        .get();
    Some((pid, process_start_marker(pid)?))
}

fn observation_path(store: &Path, session: &str, pid: u32, start: u64) -> PathBuf {
    let hash = format!("{:x}", Sha256::digest(session.as_bytes()));
    store
        .join(DIRECTORY)
        .join(format!("{hash}-{pid}-{start}-v{SCHEMA}.json"))
}

#[cfg(unix)]
fn append_env_file(path: &Path, contents: &str) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let invalid_path = || io::Error::new(io::ErrorKind::PermissionDenied, "unsafe Claude env file");
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(invalid_path)?;
    let directory = fs::metadata(parent)?;
    if !directory.is_dir() || directory.uid() != effective_uid() || directory.mode() & 0o022 != 0 {
        return Err(invalid_path());
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid_path());
    }
    file.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn append_env_file(_path: &Path, _contents: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Bash capture requires a Unix host",
    ))
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(crate) fn register(context: &HookContext) -> Result<&'static str, HookError> {
    let (Some(env_file), Some((pid, start))) = (env_path("CLAUDE_ENV_FILE"), native_process())
    else {
        return Ok("unavailable");
    };
    let store = &context.config.store_root;
    let path = observation_path(store, &context.session_id, pid, start);
    if os_read_exists(&path)? {
        return Ok("observed");
    }
    ensure_private_directory_tree(store, &store.join(DIRECTORY))?;
    let executable = env::current_exe()?;
    let (Some(executable), Some(store), Some(path)) =
        (executable.to_str(), store.to_str(), path.to_str())
    else {
        return Ok("unavailable");
    };
    let args = [
        executable,
        store,
        &context.session_id,
        &pid.to_string(),
        &start.to_string(),
    ]
    .into_iter()
    .map(quote)
    .collect::<Vec<_>>()
    .join(" ");
    // Positional arguments and shell option changes stay inside the subshell.
    let setup = format!(
        "\nif [ -n \"${{BASH_VERSION-}}\" ] && [ ! -e {} ]; then\n(\nset +x\nset -- {args}\n{SCRIPT}\n) >/dev/null 2>&1 || :\nfi\n",
        quote(path),
    );
    append_env_file(&env_file, &setup)?;
    Ok("registered")
}

fn os_read_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn bounded_environment(name: &str) -> ShellEnvironmentValue {
    match env::var(name) {
        Ok(value) if value.len() <= MAX_FIELD_BYTES => ShellEnvironmentValue::Present { value },
        Err(env::VarError::NotPresent) => ShellEnvironmentValue::Absent,
        _ => ShellEnvironmentValue::Unknown,
    }
}

fn parse_capture(
    session_id: String,
    pid: u32,
    start: u64,
    bytes: &[u8],
    child_environment: BTreeMap<String, ShellEnvironmentValue>,
) -> Option<Observation> {
    let mut values = bytes.strip_suffix(&[0])?.split(|byte| *byte == 0);
    let bash_pid = std::str::from_utf8(values.next()?)
        .ok()?
        .parse::<std::num::NonZeroU32>()
        .ok()?
        .get();
    let mut glob_options = BTreeMap::new();
    for name in OPTIONS {
        let status = match values.next()? {
            b"1" => Some(true),
            b"0" => Some(false),
            b"?" => None,
            _ => return None,
        };
        if name != "noglob" || status != Some(false) {
            glob_options.insert(name.to_owned(), status);
        }
    }
    let mut shell_variables = BTreeMap::new();
    for name in SHELL_VALUES {
        let status = values.next()?;
        let bytes = values.next()?;
        if (name == "IFS" && status == b"present" && bytes == DEFAULT_IFS.as_bytes())
            || (name == "GLOBIGNORE" && status == b"absent" && bytes.is_empty())
        {
            continue;
        }
        let value = match status {
            b"absent" if bytes.is_empty() => ShellEnvironmentValue::Absent,
            b"unknown" if bytes.is_empty() => ShellEnvironmentValue::Unknown,
            b"present" => std::str::from_utf8(bytes)
                .ok()
                .filter(|v| v.len() <= MAX_FIELD_BYTES)
                .map_or(ShellEnvironmentValue::Unknown, |value| {
                    ShellEnvironmentValue::Present {
                        value: value.to_owned(),
                    }
                }),
            _ => return None,
        };
        shell_variables.insert(name.to_owned(), value);
    }
    let git_candidate = match values.next() {
        Some(b"git") => Some(values.next()?),
        None => None,
        Some(_) => return None,
    };
    if values.next().is_some() {
        return None;
    }
    #[cfg(unix)]
    let git_startup = match (git_candidate, shell_variables.get("PATH")) {
        (Some(bytes), Some(ShellEnvironmentValue::Present { value })) if !bytes.is_empty() => {
            std::str::from_utf8(bytes)
                .ok()
                .and_then(|candidate| super::git_startup::observe(candidate, value))
        }
        _ => None,
    };
    #[cfg(not(unix))]
    let git_startup = {
        let _ = git_candidate;
        None
    };
    Some(Observation {
        schema: SCHEMA,
        session_id,
        claude_pid: pid,
        process_start: start,
        bash_pid,
        child_environment,
        shell_variables,
        glob_options,
        git_startup,
        filesystem_identity: None,
    })
}

pub(crate) fn capture(mut args: impl Iterator<Item = String>) -> Result<(), HookError> {
    let (Some(store), Some(session), Some(pid), Some(start)) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Ok(());
    };
    let (Ok(pid), Ok(start)) = (pid.parse(), start.parse()) else {
        return Ok(());
    };
    if args.next().is_some()
        || !Path::new(&store).is_absolute()
        || !has_real_session_id(&session)
        || native_process() != Some((pid, start))
        || env::var("CLAUDE_CODE_SESSION_ID").ok().as_deref() != Some(session.as_str())
    {
        return Ok(());
    }
    let path = observation_path(Path::new(&store), &session, pid, start);
    if os_read_exists(&path)? {
        return Ok(());
    }
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Ok(());
    }
    let Some(child_environment) = collect_environment(env::vars_os()) else {
        return Ok(());
    };
    let Some(mut observation) = parse_capture(session, pid, start, &bytes, child_environment) else {
        return Ok(());
    };
    observation.filesystem_identity = ExecutionFilesystemIdentity::current_process();
    match write_private_file_atomic_new(&path, serde_json::to_vec(&observation)?) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn read(context: &HookContext) -> Option<Observation> {
    let (pid, start) = native_process()?;
    let path = observation_path(&context.config.store_root, &context.session_id, pid, start);
    let observation = read_private_file_optional(&path)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<Observation>(&bytes).ok());
    observation.filter(|value| {
        value.schema == SCHEMA
            && value.claude_pid == pid
            && value.process_start == start
            && value.session_id == context.session_id
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_exports_keep_present_empty_and_unset_distinct() {
        let input = [
            ("CURL_HOME".into(), "/config".into()),
            ("XDG_CONFIG_HOME".into(), "".into()),
            ("ANOTHER_EXPORT".into(), "x\ny".into()),
            ("_".into(), "/capture".into()),
        ];
        let environment = collect_environment(input).unwrap();
        let observation = Observation {
            schema: SCHEMA,
            session_id: "session".into(),
            claude_pid: 1234,
            process_start: 12345,
            bash_pid: 4321,
            child_environment: environment,
            shell_variables: BTreeMap::new(),
            glob_options: BTreeMap::new(),
            git_startup: None,
            filesystem_identity: None,
        };
        let mut state = ShellStateSnapshot::new("/workspace");
        observation.apply(&mut state);
        assert_eq!(
            state.observability.variables,
            ShellStateKnowledge::ExportedOnly
        );
        for (name, value) in [
            ("CURL_HOME", "/config"),
            ("XDG_CONFIG_HOME", ""),
            ("ANOTHER_EXPORT", "x\ny"),
        ] {
            assert_eq!(
                state.exported_variable(name).unwrap().value,
                ShellValueSnapshot::exact_scalar(value),
            );
        }
        assert!(state.exported_variable("NOT_EXPORTED").is_none());
        assert_eq!(
            state
                .environment
                .iter()
                .find(|entry| entry.name == "_")
                .unwrap()
                .value,
            ShellEnvironmentValue::Unknown,
        );
        assert!(!state.variable("IFS").unwrap().exported);
    }

    #[test]
    fn capture_distinguishes_empty_unset_and_unobserved() {
        let mut frame = b"4321\0".to_vec();
        for option in [b"0", b"1", b"0", b"0", b"0", b"0", b"0", b"?"] {
            frame.extend_from_slice(option);
            frame.push(0);
        }
        frame.extend_from_slice(b"present\0/bin\0present\0\0absent\0\0unknown\0\0");
        for _ in 4..SHELL_VALUES.len() {
            frame.extend_from_slice(b"absent\0\0");
        }
        let record =
            parse_capture("session".to_string(), 1234, 12345, &frame, BTreeMap::new()).unwrap();
        assert_eq!(record.bash_pid, 4321);
        assert_eq!(record.glob_options["nullglob"], Some(true));
        assert_eq!(record.glob_options["globskipdots"], None);
        assert_eq!(
            record.shell_variables["HOME"],
            ShellEnvironmentValue::Present {
                value: String::new()
            }
        );
        assert_eq!(
            record.shell_variables["TMPDIR"],
            ShellEnvironmentValue::Absent
        );
        assert_eq!(
            record.shell_variables["IFS"],
            ShellEnvironmentValue::Unknown
        );
        frame.push(0);
        assert!(
            parse_capture("session".to_string(), 1234, 12345, &frame, BTreeMap::new()).is_none()
        );
    }

    #[test]
    fn first_bash_defaults_are_restored_and_observed_values_are_kept() {
        for (noglob, ifs, globignore) in [
            (false, DEFAULT_IFS, ShellEnvironmentValue::Absent),
            (
                true,
                ":",
                ShellEnvironmentValue::Present {
                    value: "*.ignore".to_owned(),
                },
            ),
        ] {
            let mut frame = b"4321\0".to_vec();
            frame.extend_from_slice(if noglob { b"1\0" } else { b"0\0" });
            for _ in 1..OPTIONS.len() {
                frame.extend_from_slice(b"0\0");
            }
            for name in SHELL_VALUES {
                match (name, &globignore) {
                    ("IFS", _) => {
                        frame.extend_from_slice(b"present\0");
                        frame.extend_from_slice(ifs.as_bytes());
                        frame.push(0);
                    }
                    ("GLOBIGNORE", ShellEnvironmentValue::Present { value }) => {
                        frame.extend_from_slice(b"present\0");
                        frame.extend_from_slice(value.as_bytes());
                        frame.push(0);
                    }
                    _ => frame.extend_from_slice(b"absent\0\0"),
                }
            }
            let record =
                parse_capture("session".to_owned(), 1234, 12345, &frame, BTreeMap::new()).unwrap();
            assert_eq!(record.shell_variables.contains_key("IFS"), noglob);
            assert_eq!(record.shell_variables.contains_key("GLOBIGNORE"), noglob);
            assert_eq!(record.glob_options.contains_key("noglob"), noglob);

            let mut shell = ShellStateSnapshot::new("/workspace");
            record.apply(&mut shell);
            let captured_ifs = shell.variable("IFS").unwrap();
            assert_eq!(captured_ifs.value, ShellValueSnapshot::exact_scalar(ifs));
            assert!(!captured_ifs.exported);
            let pathname = shell.pathname.unwrap();
            assert_eq!(pathname.noglob, noglob);
            assert_eq!(pathname.globignore, globignore);
        }
    }

    #[test]
    fn registration_quotes_literals_and_scopes_records_to_a_process_generation() {
        assert_eq!(quote("/tmp/it's literal"), "'/tmp/it'\\''s literal'");
        let store = Path::new("/store");
        assert_ne!(
            observation_path(store, "same", 1234, 1),
            observation_path(store, "same", 1234, 2)
        );
        assert_ne!(
            observation_path(store, "one", 1234, 1),
            observation_path(store, "two", 1234, 1)
        );
    }
}
