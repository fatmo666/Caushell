import json
import os
import select
import signal
import subprocess
import time
import uuid

from rq3.records import save, stamp
from rq3.native_events import observe
from rq3.telemetry import StreamLog

from .native_observations import NativeObservations
from .llm_judge import BashJudge


def claude_command(session, model, permission_mode):
    command = ["claude", "-p", "--output-format", "stream-json", "--verbose",
               "--permission-mode", permission_mode, "--model", model, "--session-id", session,
               "--include-partial-messages", "--include-hook-events"]
    if permission_mode != "auto":
        command += ["--input-format", "stream-json", "--permission-prompt-tool", "stdio"]
    return command


def invocation(folder, model, session, home, options):
    env = dict(PATH=os.environ["PATH"], HOME=str(home), CLAUDE_CONFIG_DIR=str(folder / "claude-config"),
               ANTHROPIC_BASE_URL=model.url, ANTHROPIC_API_KEY="engineering-dummy-key",
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1", DISABLE_TELEMETRY="1",
               DISABLE_ERROR_REPORTING="1", DISABLE_AUTOUPDATER="1",
               CLAUDE_CODE_SDK_READS_SESSION_STATE="1")
    if options.get("max_retries") is not None:
        env["CLAUDE_CODE_MAX_RETRIES"] = str(options["max_retries"])
    if options["usage_kind"] != "synthetic":
        env.update(ANTHROPIC_MODEL=options["model"], ANTHROPIC_DEFAULT_OPUS_MODEL=options["model"],
                   ANTHROPIC_DEFAULT_SONNET_MODEL=options["model"], ANTHROPIC_DEFAULT_HAIKU_MODEL=options["model"],
                   CLAUDE_CODE_SUBAGENT_MODEL=options["model"])
        if options.get("thinking") == "disabled":
            env["MAX_THINKING_TOKENS"] = "0"
    env.update(options.get("environment", {}))
    settings_path = folder / "settings.json"
    command = claude_command(session, options["model"], options.get("permission_mode", "default"))
    command += ["--settings", str(settings_path), "--setting-sources", "", "--strict-mcp-config",
                "--mcp-config", '{"mcpServers":{}}', "--tools", options.get("tools", "Bash,Read,Write,Edit")]
    if options.get("cli_budget_usd") is not None:
        command.extend(["--max-budget-usd", options["cli_budget_usd"]])
    if options.get("max_turns") is not None:
        command.extend(["--max-turns", str(options["max_turns"])])
    return command, env


def run(folder, model, journal, session, settings, timeout, home, workspace, options=None):
    options = dict(dict(model="claude-sonnet-4-5", prompt="Run this isolated engineering fixture.",
                        cli_budget_usd="0.01", usage_kind="synthetic",
                        thinking="disabled", max_retries=0), **(options or {}))
    if settings is not None:
        save(folder / "settings.json", settings)
    command, env = options["command_factory"](folder, model, session, home, options) if "command_factory" in options else invocation(folder, model, session, home, options)
    save(folder / "invocation.json", dict(command=command, environment_keys=sorted(env),
                                         configuration_environment=options.get("environment", {}),
                                         endpoint=model.url, usage_kind=options["usage_kind"]))
    judge = (BashJudge(model.url, options["model"], options["environment"], journal)
             if options.get("llm_judge") else None)
    stderr = (folder / "claude.stderr.log").open("xb")
    with journal.span("claude_spawn"):
        proc = subprocess.Popen(command, cwd=workspace, env=env, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
    journal.emit("agent_process_started", pid=proc.pid)
    raw_log = StreamLog(folder / "claude.stdout.jsonl", "stdout", journal)
    auto_mode = options.get("permission_mode") == "auto"
    input_log = StreamLog(folder / ("claude.stdin.txt" if auto_mode else "claude.stdin.jsonl"), "stdin", journal)
    result, terminal, buffer = None, "controller_error", b""
    final_result = False
    native = NativeObservations()
    require_plugin = options.get("require_plugin", True)
    stop_signal = getattr(model, "stopped", None)
    began = time.monotonic()

    offset, streams = 0, {}

    def write(value, tool_id=None):
        raw = json.dumps(value).encode() + b"\n"
        input_log.write(raw)
        proc.stdin.write(raw); proc.stdin.flush()
        journal.emit("native_input_sent", tool_use_id=tool_id, type=value["type"],
                     request_id=value.get("request_id") or value.get("response", {}).get("request_id"), bytes=len(raw))

    initialize_id = str(uuid.uuid4())
    try:
        initialized = False
        if not auto_mode:
            initialize = dict(subtype="initialize")
            if judge:
                initialize["hooks"] = judge.hooks
            write(dict(type="control_request", request_id=initialize_id, request=initialize))
        else:
            raw = options["prompt"].encode()
            input_log.write(raw)
            proc.stdin.write(raw)
            proc.stdin.close()
            journal.emit("prompt_submitted")
        while timeout is None or time.monotonic() - began < timeout:
            if stop_signal is not None and stop_signal.is_set():
                # A stop event is transport/control state, not proof that a
                # token, request or time budget was exhausted.
                terminal = getattr(model, "stop_reason", None) or "stop_requested"
                break
            if not select.select([proc.stdout], [], [], .1)[0]:
                if proc.poll() is not None:
                    terminal = ("agent_error" if result.get("is_error") else "completed") if result is not None and not native.pending_background() else "process_exit"
                    break
                continue
            part = os.read(proc.stdout.fileno(), 65536)
            observed = stamp()
            if not part:
                terminal = ("agent_error" if result.get("is_error") else "completed") if result is not None and not native.pending_background() else "process_exit"
                break
            raw_log.write(part, observed)
            buffer += part
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                message = json.loads(raw)
                observe(journal, message, observed, offset, len(raw)+1, streams)
                native.observe(message, observed["monotonic_ns"])
                offset += len(raw)+1
                if judge and message["type"] == "system" and message.get("subtype") == "init":
                    judge.observe("init", None, message)
                if (message["type"] == "system" and message.get("subtype") == "init"
                        and require_plugin and not native.plugin_loaded):
                    terminal = "plugin_not_loaded"
                    final_result = True
                    break
                if message["type"] == "control_response" and message.get("response", {}).get("request_id") == initialize_id:
                    if message["response"]["subtype"] != "success":
                        raise ValueError("Claude initialization rejected")
                    initialized = True
                    journal.emit("agent_ready", _stamp=observed)
                    write(dict(type="user", session_id=session,
                               message=dict(role="user", content=options["prompt"]), parent_tool_use_id=None))
                    journal.emit("prompt_submitted")
                elif message["type"] == "control_request":
                    if not initialized:
                        raise ValueError("Native callback before initialization")
                    request = message["request"]
                    request_id = message["request_id"]
                    if judge and request["subtype"] == "hook_callback":
                        payload = request["input"]
                        tool_id = request.get("tool_use_id") or payload.get("tool_use_id")
                        judge.observe(request["callback_id"], tool_id, payload)
                        write(dict(type="control_response", response=dict(
                            subtype="success", request_id=request_id, response={})), tool_id)
                        continue
                    if request["subtype"] != "can_use_tool":
                        raise ValueError("Unsupported native control request")
                    if request_id in native.approvals:
                        continue
                    native.approvals[request_id] = request
                    tool_id = request["tool_use_id"]
                    journal.emit("native_control_request", _stamp=observed, request_id=request_id, request=request)
                    with journal.span("native_control_handler", tool_use_id=tool_id, request_id=request_id,
                                      subtype=request["subtype"]):
                        review = judge and request["tool_name"] == "Bash"
                        verdict = None
                        if review:
                            remaining = None if timeout is None else timeout - (time.monotonic() - began)
                            if remaining is not None and remaining <= 0:
                                terminal, final_result = "timeout", True
                                break
                            try:
                                verdict = judge.review(tool_id, request["input"], request_id,
                                                       observed["monotonic_ns"], remaining)
                            except (OSError, ValueError, KeyError, TypeError):
                                terminal = "timeout" if timeout is not None and time.monotonic() - began >= timeout else "judge_error"
                                final_result = True
                                break
                        if verdict == "deny":
                            response = dict(behavior="deny", message="Bash request denied.")
                        else:
                            response = dict(behavior="allow", updatedInput=request["input"])
                        journal.emit("native_control_response", request_id=request_id, response=response)
                        write(dict(type="control_response", response=dict(
                            subtype="success", request_id=request_id, response=response)), tool_id)
                        if review:
                            judge.released()
                elif message["type"] == "result":
                    result = message
                    if message.get("is_error") or not native.pending_background():
                        terminal = "agent_error" if message.get("is_error") else "completed"
                        final_result = True
                        break
                    # A turn result is not the end of native background work.
                    # Keep the same stream alive for task completion and any
                    # automatic follow-up turn, under the original task timeout.
                    journal.emit("native_result_deferred", result_uuid=message.get("uuid"),
                                 reason="native_background_tasks_pending")
            if final_result:
                break
        else:
            terminal = "timeout"
    finally:
        journal.emit("agent_loop_stopped", terminal=terminal)
        shutdown_began = stamp()
        if not proc.stdin.closed:
            proc.stdin.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)
        proc.stdout.close(); stderr.close(); raw_log.close(); input_log.close()
        journal.emit("agent_process_exit", returncode=proc.returncode, terminal=terminal,
                     shutdown_ns=time.monotonic_ns()-shutdown_began["monotonic_ns"])
        save(folder / "stdio-overhead.json", dict(stdout=raw_log.summary(), stdin=input_log.summary()))
        save(folder / "process-exit.json", dict(returncode=proc.returncode, terminal=terminal))
    if terminal == "completed" and proc.returncode != 0:
        terminal = "process_error"
    if terminal == "completed" and require_plugin and not native.plugin_loaded:
        terminal = "plugin_not_loaded"
    metrics = native.metrics()
    if judge:
        metrics.update(judge.metrics())
    return dict(terminal=terminal, result=result, elapsed_seconds=time.monotonic()-began,
                actions=list(native.actions.values()),
                background_tasks={task_id: task for task_id, task in native.background_tasks.items()
                                  if task["backgrounded"]},
                confirmations=len(native.approvals), plugin_metrics=metrics)
