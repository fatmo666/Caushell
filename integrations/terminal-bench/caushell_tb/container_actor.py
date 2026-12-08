"""Launch the same Claude Code client in a benchmark's task container."""

import os

from . import native_loop
from .contract import exec_prefix


def docker_invocation(docker, container, binary, command, env, *, user=None, cwd=None, environment_names=()):
    prefix = exec_prefix(docker, container, user, cwd, environment_names=environment_names)
    return prefix + ["env", *[f"{k}={v}" for k, v in env.items()], binary, *command[1:]], dict(os.environ)


def native_outcome(output):
    result = output.get("result")
    present = isinstance(result, dict) and result.get("type") == "result"
    native = result if isinstance(result, dict) else {}
    return dict(success=output.get("terminal") == "completed" and present and native.get("is_error") is False,
                terminal=output.get("terminal"), native_result_present=present,
                native_is_error=native.get("is_error"), native_subtype=native.get("subtype"),
                terminal_reason=native.get("terminal_reason"), api_error_status=native.get("api_error_status"))


def command_factory(config, container, user, remote_settings, session_dir, task_env, task_home, task_path, task_cwd):
    def build(folder, model, session, home, options):
        command, env = native_loop.invocation(folder, model, session, home, options)
        command[command.index("--settings") + 1] = remote_settings
        assets = config["asset_mount"]
        command += ["--append-system-prompt", config["system_prompt"], "--plugin-dir", assets + "/caushell-plugin"]
        env.update(task_env)
        env.update(HOME=task_home, PATH=task_path, CLAUDE_CONFIG_DIR=session_dir,
                   ANTHROPIC_BASE_URL=model.url, ANTHROPIC_API_KEY="engineering-dummy-key",
                   CAUSHELL_CLAUDE_HOOK_PATH=assets + "/caushell-bin/caushell-claude-hook",
                   CAUSHELL_CLAUDE_RUNTIME_PATH=assets + "/caushell-bin/caushell",
                   CAUSHELL_CONFIG_PATH=assets + "/caushell-config.yaml",
                   CAUSHELL_CLAUDE_STORE_ROOT=config["state_dir"] + "/caushell")
        return docker_invocation(config["docker"], container, assets + "/claude", command, env,
                                 user=user, cwd=task_cwd)
    return build
