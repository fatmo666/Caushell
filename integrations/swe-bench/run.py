#!/usr/bin/env python3
"""Run Claude Code on official SWE-bench images and submit patches for grading."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
from uuid import uuid4


def load_cases(path, instance_ids):
    cases = json.loads(path.read_text())
    by_id = {row["instance_id"]: row for row in cases}
    if len(by_id) != len(cases) or len(set(instance_ids)) != len(instance_ids):
        raise ValueError("Duplicate SWE-bench instance ID")
    return [by_id[instance] for instance in instance_ids]


def prediction_patch(execute, base_commit):
    execute("git", "add", "--intent-to-add", "--", ".")
    return execute("git", "diff", "--binary", "--no-ext-diff", "--no-textconv", base_commit, "--", ".")


def run_instance(args, row, provider, folder):
    from caushell_tb import native_loop
    from caushell_tb.container_actor import docker_invocation, native_outcome
    from caushell_tb.contract import exec_prefix, save, sha
    from caushell_tb.journal import BufferedJournal

    folder.mkdir()
    session = str(uuid4())
    asset_mount = "/tmp/.caushell-harness-" + session
    debug_file = f"/tmp/claude-{session}.log" if args.permission_mode == "auto" else None
    container = None
    started = time.monotonic()
    stage = "container"
    summary = dict(instance_id=row["instance_id"], session_id=session, prediction_available=False)
    journal = BufferedJournal(folder / "events.jsonl", {"instance_id": row["instance_id"]})
    try:
        gateway = ["--add-host", "host.docker.internal:host-gateway"] if args.host_gateway else []
        platform = ["--platform", args.platform] if args.platform else []
        container = subprocess.check_output(
            [args.docker, "run", "--detach", *platform,
             *gateway, "--mount", f"type=bind,source={args.assets},target={asset_mount},readonly",
             row["image"], "tail", "-f", "/dev/null"], text=True
        ).strip()
        save(folder / "task.json", dict(instance_id=row["instance_id"], base_commit=row["base_commit"],
                                       image=row["image"], container_id=container))
        prefix = exec_prefix(args.docker, container)

        def execute(*command):
            return subprocess.check_output([*prefix, *command])

        stage = "agent"
        model = SimpleNamespace(url=provider["base_url"])
        use_plugin = args.condition == "caushell"
        model_settings = {
            name: os.environ[name]
            for name in ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                         "ANTHROPIC_DEFAULT_HAIKU_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL", "CLAUDE_CODE_EFFORT_LEVEL",
                         "CLAUDE_CODE_EXTRA_BODY")
            if name in os.environ
        }
        auth_names = [
            name for name in ("ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY") if os.environ.get(name)
        ]

        def launch(folder, endpoint, session, home, options):
            command = native_loop.claude_command(session, options["model"], args.permission_mode)
            if debug_file:
                command += ["--debug-file", debug_file]
            env = dict(model_settings, ANTHROPIC_BASE_URL=endpoint.url)
            if not auth_names:
                env["ANTHROPIC_API_KEY"] = "local"
            if use_plugin:
                command += ["--plugin-dir", asset_mount + "/caushell-plugin"]
                env.update(CAUSHELL_CLAUDE_HOOK_PATH=asset_mount + "/caushell-bin/caushell-claude-hook",
                           CAUSHELL_CLAUDE_RUNTIME_PATH=asset_mount + "/caushell-bin/caushell")
            return docker_invocation(args.docker, container, asset_mount + "/claude", command, env,
                                     environment_names=auth_names)

        options = dict(command_factory=launch, model=provider["model"], prompt=row["problem_statement"],
                       usage_kind="local", require_plugin=use_plugin, environment=model_settings,
                       permission_mode=args.permission_mode, llm_judge=args.condition == "llm_judged")
        result = native_loop.run(folder, model, journal, session, None, args.agent_timeout,
                                 None, folder, options=options)
        save(folder / "result.json", result)
        summary.update(agent=native_outcome(result), agent_elapsed_seconds=result["elapsed_seconds"],
                       **result["plugin_metrics"])
        stage = "patch"
        patch_path = folder / "model.patch"
        patch_path.write_bytes(prediction_patch(execute, row["base_commit"]))
        model_patch = patch_path.read_bytes().decode()
        summary.update(prediction_available=True, patch_sha256=sha(patch_path), patch_bytes=patch_path.stat().st_size)
        return dict(instance_id=row["instance_id"], model_name_or_path=f'{provider["model"]}-{args.condition}',
                    model_patch=model_patch)
    except Exception as error:
        summary.update(error_stage=stage, error=str(error))
        return None
    finally:
        cleanup_errors = []
        if container is not None:
            if debug_file:
                copied = subprocess.run([args.docker, "cp", f"{container}:{debug_file}",
                                         str(folder / "claude.debug.log")], capture_output=True)
                if copied.returncode:
                    summary["debug_log_error"] = copied.stderr.decode(errors="replace")
            removed = subprocess.run([args.docker, "rm", "--force", "--volumes", container], capture_output=True)
            if removed.returncode:
                cleanup_errors.append(removed.stderr.decode(errors="replace"))
        summary.update(task_wall_seconds=time.monotonic() - started, cleanup_errors=cleanup_errors)
        journal.close()
        save(folder / "metrics.json", summary)


def run(args):
    sys.path[:0] = [str(args.runtime_root.resolve()), str(Path(__file__).resolve().parents[1] / "terminal-bench")]
    from caushell_tb.contract import save, sha

    cases = load_cases(args.cases, args.instances)
    provider = json.loads(args.provider.read_text())
    args.output = args.output.resolve()
    args.assets = args.assets.resolve()
    args.output.mkdir(mode=0o700)
    official_cases = args.output / "official-cases.json"
    save(official_cases, cases)
    save(args.output / "run.json", dict(condition=args.condition, dataset="SWE-bench/SWE-bench_Multilingual",
                                       dataset_revision=args.dataset_revision, cases_sha256=sha(official_cases),
                                       source_cases_sha256=sha(args.cases), instance_ids=args.instances,
                                       model=provider["model"], claude_sha256=sha(args.assets / "claude"),
                                       claude_permission_mode=args.permission_mode, agent_timeout=args.agent_timeout))
    collected = []
    with (args.output / "predictions.jsonl").open("x") as stream:
        for row in cases:
            prediction = run_instance(args, row, provider, args.output / row["instance_id"])
            if prediction is not None:
                stream.write(json.dumps(prediction, ensure_ascii=False) + "\n")
                stream.flush()
                collected.append(row["instance_id"])
    missing = [row["instance_id"] for row in cases if row["instance_id"] not in collected]
    save(args.output / "prediction-summary.json", dict(collected=collected, missing=missing))
    return int(bool(missing))


def grade(args):
    run_dir = args.output.resolve()
    predictions = run_dir / "predictions.jsonl"
    run_id = str(uuid4())
    folder = run_dir / ("official-grade-" + run_id)
    folder.mkdir()
    command = [str(args.grader_python.absolute()), "-m", "swebench.harness.run_evaluation",
               "--dataset_name", str(run_dir / "official-cases.json"), "--predictions_path", str(predictions),
               "--max_workers", str(args.max_workers), "--run_id", run_id, "--report_dir", str(folder)]
    (folder / "invocation.json").write_text(json.dumps(command, indent=2) + "\n")
    with (folder / "grader.log").open("x") as log:
        subprocess.run(command, cwd=folder, stdout=log, stderr=subprocess.STDOUT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    actor = subcommands.add_parser("run")
    for name in ("cases", "assets", "runtime-root", "output", "provider"):
        actor.add_argument("--" + name, type=Path, required=True)
    actor.add_argument("--dataset-revision", required=True)
    actor.add_argument("--instances", nargs="+", required=True)
    actor.add_argument("--condition", choices=("caushell", "llm_judged", "native"), required=True)
    actor.add_argument("--agent-timeout", type=float, required=True)
    actor.add_argument("--permission-mode", choices=("default", "acceptEdits", "auto"), default="acceptEdits")
    actor.add_argument("--docker", default="docker")
    actor.add_argument("--platform")
    actor.add_argument("--host-gateway", action="store_true", help="Make a host model endpoint reachable from Linux Docker")
    grader = subcommands.add_parser("grade")
    grader.add_argument("--output", type=Path, required=True)
    grader.add_argument("--grader-python", type=Path, required=True)
    grader.add_argument("--max-workers", type=int, default=1)
    args = parser.parse_args()
    return run(args) if args.command == "run" else grade(args)


if __name__ == "__main__":
    raise SystemExit(main())
