//! Real CLI/private-host protocol, persistent store and fresh filesystem facts.
//! Submitted interpreter/source commands are judged but are never executed.
#![cfg(unix)]
use caushell::host::*;
use caushell_runner::ResourceOwner;
use caushell_types::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

struct Client {
    process: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    root: PathBuf,
}
impl Client {
    fn start(root: PathBuf) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_caushell"))
            .arg("serve-host-stdio")
            .arg("--config")
            .arg(root.join("defaults.yaml"))
            .arg("--store")
            .arg(root.join("store"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: process.stdin.take(),
            output: BufReader::new(process.stdout.take().unwrap()),
            process,
            root,
        }
    }
    fn rpc(&mut self, request: HostRequest) -> HostResponse {
        let input = self.input.as_mut().unwrap();
        serde_json::to_writer(&mut *input, &request).unwrap();
        input.write_all(b"\n").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0, "host exited");
        serde_json::from_str(&line).unwrap()
    }
    fn framed(&mut self, command: &str, intent: CheckIntent) -> HostCheck {
        let mut shell = ShellStateSnapshot::new(self.root.join("work").to_str().unwrap())
            .with_variable_knowledge(ShellStateKnowledge::Complete)
            .with_alias_knowledge(ShellStateKnowledge::Complete)
            .with_function_knowledge(ShellStateKnowledge::Complete);
        for name in [
            "BASH_ENV",
            "ENV",
            "PYTHONPATH",
            "PYTHONHOME",
            "PYTHONPYCACHEPREFIX",
        ] {
            shell = shell.with_environment_observation(name, ShellEnvironmentValue::Absent);
        }
        let mut request = RuntimeCheckRequest {
            intent,
            session_id: SessionId::new("host-module"),
            command: command.into(),
            shell_state_before: shell,
            shell_kind: ShellKind::Bash,
            runtime: RuntimeMetadata {
                runtime_name: "owned-host".into(),
                tool_name: None,
                shell_runtime_capabilities: ShellRuntimeCapabilities::request_only(),
            },
            home: None,
            workspace_root: Some(self.root.join("work").to_str().unwrap().into()),
        };
        let HostResponse::ExecutionFramePlan(plan) =
            self.rpc(HostRequest::ExecutionFramePlan(ExecutionFramePlanRequest {
                request: request.clone(),
                executor_instance_id: "module-executor".into(),
            }))
        else {
            panic!()
        };
        request.shell_state_before.execution_frame = Some(ExecutionFrameObservation {
            variable_values: Vec::new(),
            integer_variables: Default::default(),
            archive_defaults: Default::default(),
            native_variants: Default::default(),
            binding: plan.binding,
            variables: Vec::new(),
            environment: request.shell_state_before.environment.clone(),
            pathname: None,
        });
        HostCheck {
            request,
            owner: ResourceOwner {
                session_id: SessionId::new("host-module"),
                runtime_name: "owned-host".into(),
                executor_instance_id: "module-executor".into(),
                namespace_id: "owned-module-ns".into(),
            },
            lifetime_ms: 60_000,
            git_runtime_layout: None,
        }
    }
    fn check(&mut self, check: HostCheck) -> RuntimeCheckResponse {
        let HostResponse::Check(response) = self.rpc(HostRequest::Check(check)) else {
            panic!()
        };
        response
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.process.wait();
    }
}
fn fixture() -> PathBuf {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "host-module-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(root.join("work")).unwrap();
    fs::write(root.join("defaults.yaml"), "{}\n").unwrap();
    fs::write(root.join("work/a.py"), "never executed").unwrap();
    root
}

#[test]
fn private_git_layout_is_scoped_to_one_judge_only_check() {
    let root = fixture();
    fs::create_dir(root.join("work/.git")).unwrap();
    fs::write(root.join("work/.git/config"), "").unwrap();
    fs::write(root.join("work/note"), "note\n").unwrap();
    let mut client = Client::start(root.clone());
    let layout = GitRuntimeLayout {
        variant: "observed_git".into(),
        system_config: root.join("gitconfig").to_str().unwrap().into(),
        configuration_snapshot_held: true,
    };
    for (held, expected) in [(false, Decision::NeedApproval), (true, Decision::Allow), (false, Decision::NeedApproval)] {
        let mut check = client.framed("git diff -- note", CheckIntent::JudgeOnly);
        let frame = check.request.shell_state_before.execution_frame.as_mut().unwrap();
        frame.native_variants.insert("git".into(), layout.variant.clone());
        check.git_runtime_layout = held.then(|| layout.clone());
        let HostResponse::Check(response) = client.rpc(HostRequest::Check(check)) else { panic!() };
        assert_eq!(response.decision, expected, "{:?}", response.reasons);
        assert!(response.check_receipt.is_none());
    }
}

#[test]
fn private_host_checks_python_modules_with_the_normal_policy() {
    let root = fixture();
    let mut client = Client::start(root.clone());
    for (command, decision) in [
        ("python3 -m py_compile a.py", Decision::Allow),
        ("python3 -m py_compile a.py; rm a.py", Decision::NeedApproval),
        ("python3 -m caushell_unregistered_module", Decision::NeedApproval),
    ] {
        let check = client.framed(command, CheckIntent::JudgeOnly);
        let response = client.check(check);
        assert_eq!(response.decision, decision, "{command}: {:?}", response.reasons);
    }
    assert!(!root.join("work/__pycache__").exists());

    let check = client.framed("python3 -m py_compile a.py", CheckIntent::ProposeForExecution);
    let binding = check.request.shell_state_before.execution_frame.as_ref().unwrap().binding.clone();
    assert_eq!(client.check(check).decision, Decision::Allow);
    let response = client.rpc(HostRequest::BeginExecution(binding.clone()));
    assert!(matches!(response, HostResponse::BeginExecution(actual) if actual == binding));
    client.rpc(HostRequest::CompleteExecution(ExecutionCompletion {
        binding,
        executed: true,
    }));
    client.input.take();
    assert!(client.process.wait().unwrap().success());
    drop(client);
    fs::remove_dir_all(root).unwrap();
}
