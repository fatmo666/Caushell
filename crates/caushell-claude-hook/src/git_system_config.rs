use std::{
    io::Read,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::find_executable_on_path;

const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PROBE_BYTES: u64 = 65_536;

pub(crate) fn observe(workspace: &Path) -> Option<String> {
    let executable = find_executable_on_path("git")?;
    if !executable.is_absolute() || executable.starts_with(workspace) {
        return None;
    }
    let executable = executable.canonicalize().ok()?;
    if executable.starts_with(workspace.canonicalize().ok()?) {
        return None;
    }
    default_system_config(&executable)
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
