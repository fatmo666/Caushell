use std::{
    fs::{self, File},
    io::Read,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use caushell_types::{FileContentIdentity, GitStartupObservation};

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PROBE_BYTES: u64 = 65_536;

pub(crate) fn observe(executable: &str, path_environment: &str) -> Option<GitStartupObservation> {
    let path = Path::new(executable);
    let identity = installed_git_identity(path)?;
    let system_config = default_system_config(path)?;
    (installed_git_identity(path)? == identity).then(|| GitStartupObservation {
        executable: executable.into(),
        executable_identity: identity,
        path_environment: path_environment.into(),
        system_config,
    })
}

fn installed_git_identity(path: &Path) -> Option<FileContentIdentity> {
    if !path.is_absolute() || path.file_name()? != "git" {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    // Run the Git probe only for a native executable in a system-owned tree.
    for ancestor in path
        .parent()?
        .ancestors()
        .chain(canonical.parent()?.ancestors())
    {
        let directory = fs::metadata(ancestor).ok()?;
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
            return None;
        }
    }
    if fs::symlink_metadata(path).ok()?.uid() != 0 {
        return None;
    }
    let metadata = fs::metadata(&canonical).ok()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o7022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return None;
    }
    let mut file = File::open(canonical).ok()?;
    let identity = FileContentIdentity::from_metadata(&metadata);
    if FileContentIdentity::from_metadata(&file.metadata().ok()?) != identity {
        return None;
    }
    let mut magic = [0; 4];
    file.read_exact(&mut magic).ok()?;
    if !matches!(
        magic,
        [0x7f, b'E', b'L', b'F']
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xca, 0xfe, 0xba, 0xbf]
    ) {
        return None;
    }
    Some(identity)
}

fn default_system_config(executable: &Path) -> Option<String> {
    let output = probe(executable, &["var", "GIT_CONFIG_SYSTEM"])?;
    if output.status.success() {
        return absolute_path(
            std::str::from_utf8(&output.stdout)
                .ok()?
                .strip_suffix('\n')?,
        );
    }
    let output = probe(
        executable,
        &[
            "config",
            "--system",
            "--no-includes",
            "--show-origin",
            "--name-only",
            "--null",
            "--list",
        ],
    )?;
    if output.status.success() {
        let origin = output.stdout.split(|byte| *byte == 0).next()?;
        return absolute_path(std::str::from_utf8(origin).ok()?.strip_prefix("file:")?);
    }
    let path = std::str::from_utf8(&output.stderr)
        .ok()?
        .strip_prefix("fatal: unable to read config file '")?
        .strip_suffix("': No such file or directory\n")?;
    absolute_path(path)
}

fn absolute_path(path: &str) -> Option<String> {
    (Path::new(path).is_absolute() && !path.contains(['\0', '\n', '\r'])).then(|| path.to_owned())
}

fn probe(executable: &Path, arguments: &[&str]) -> Option<Output> {
    let mut child = Command::new(executable)
        .arg("--no-pager")
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take()?;
    thread::scope(|scope| {
        let stdout = scope.spawn(|| bounded_read(stdout));
        let stderr = scope.spawn(|| bounded_read(stderr));
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                _ => {
                    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
                    let _ = child.wait();
                    return None;
                }
            }
        };
        Some(Output {
            status,
            stdout: stdout.join().ok()??,
            stderr: stderr.join().ok()??,
        })
    })
}

fn bounded_read(reader: impl Read) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_PROBE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_PROBE_BYTES).then_some(bytes)
}
