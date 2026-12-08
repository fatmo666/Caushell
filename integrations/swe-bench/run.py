#!/usr/bin/env python3
"""Run Claude Code on official SWE-bench images and submit patches for grading."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from uuid import uuid4


def load_cases(path, instance_ids):
    cases = json.loads(path.read_text())
    by_id = {row["instance_id"]: row for row in cases}
    if len(by_id) != len(cases) or len(set(instance_ids)) != len(instance_ids):
        raise ValueError("Duplicate SWE-bench instance ID")
    selected = [by_id[instance] for instance in instance_ids]
    for row in selected:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+-\d+", row["instance_id"]):
            raise ValueError("Invalid SWE-bench instance ID")
        if not re.fullmatch(r"[0-9a-f]{40}", row["base_commit"]):
            raise ValueError("SWE-bench row lacks a full base commit")
        if not row["image"] or not row["problem_statement"]:
            raise ValueError("SWE-bench row lacks an official image or problem statement")
    return selected


def prediction_patch(execute, base_commit):
    execute("git", "add", "--intent-to-add", "--", ".")
    return execute("git", "diff", "--binary", "--no-ext-diff", "--no-textconv", base_commit, "--", ".")


def run_instance(args, row, provider, system_prompt, folder):
    from caushell_tb import native_loop
    from caushell_tb.container_actor import command_factory, native_outcome
    from caushell_tb.contract import (exec_prefix, inspect_image_configuration, save, sha,
                                     validate_container, validate_native_client)
    from caushell_tb.journal import BufferedJournal
    from caushell_tb.provider import Provider

    folder.mkdir()
    session = str(uuid4())
    asset_mount = "/tmp/.caushell-harness-" + session
    state = "/tmp/.claude-session-" + session
    container = None
    model = None
    started = time.monotonic()
    stage = "image"
    summary = dict(instance_id=row["instance_id"], session_id=session, prediction_available=False)
    journal = BufferedJournal(folder / "events.jsonl", {"instance_id": row["instance_id"]})
    try:
        image = inspect_image_configuration(args.docker, row["image"], args.platform)
        validate_native_client(args.assets, image)
        image_config = image["Config"]
        manifest = (image.get("Descriptor") or {}).get("digest")
        cwd = image_config["WorkingDir"]
        save(folder / "task.json", dict(instance_id=row["instance_id"], base_commit=row["base_commit"],
                                       image=row["image"], image_id=image["Id"], image_user=image_config.get("User"),
                                       image_manifest=manifest, cwd=cwd, platform=args.platform))
        stage = "container"
        gateway = ["--add-host", "host.docker.internal:host-gateway"] if args.host_gateway else []
        container = subprocess.check_output(
            [args.docker, "run", "--detach", "--init", "--pull", "never", "--platform", args.platform,
             *gateway, "--mount", f"type=bind,source={args.assets},target={asset_mount},readonly",
             "--entrypoint", "/bin/bash", row["image"], "-c", "exec tail -f /dev/null"], text=True
        ).strip()
        info = json.loads(subprocess.check_output([args.docker, "inspect", container]))[0]
        validate_container(info, image["Id"], args.assets, asset_mount, args.output, expected_manifest=manifest)
        prefix = exec_prefix(args.docker, container, cwd=cwd)

        def execute(*command, data=None):
            return subprocess.run([*prefix, *command], input=data, stdout=subprocess.PIPE, check=True).stdout

        if execute("git", "rev-parse", "HEAD").strip().decode() != row["base_commit"]:
            raise ValueError("Official container checkout differs from the task base commit")
        if execute("git", "status", "--porcelain"):
            raise ValueError("Official container checkout is already modified")
        settings = {"hasCompletedOnboarding": True}
        config_path = state + "/settings.json"
        execute("/bin/bash", "-c", 'umask 077; mkdir "$1" && cat >"$2"', "bash", state,
                config_path, data=json.dumps(settings).encode())
        stage = "agent"
        model = Provider(folder / "provider", provider)
        caushell_config = asset_mount + "/caushell-config.yaml" if (args.assets / "caushell-config.yaml").is_file() else None
        launch = command_factory(
            dict(docker=args.docker, asset_mount=asset_mount, state_dir=state,
                 system_prompt=system_prompt, caushell_config=caushell_config),
            container, None, config_path, state + "/sessions", {}, None, None, cwd)
        options = dict(command_factory=launch, model=provider["model"], prompt=row["problem_statement"],
                       usage_kind="local", permission_mode=args.permission_mode, tools="default",
                       require_plugin=args.condition == "caushell", max_retries=None, cli_budget_usd=None,
                       thinking="adaptive", environment={"CLAUDE_CODE_EFFORT_LEVEL": "high"})
        result = native_loop.run(folder, model, journal, session, settings, args.agent_timeout,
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
        if model is not None:
            try:
                model.close()
            except Exception as error:
                cleanup_errors.append(str(error))
        if container is not None:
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
    system_prompt = args.system_prompt.read_text() if args.system_prompt else ""
    args.output = args.output.resolve()
    args.assets = args.assets.resolve()
    args.output.mkdir(mode=0o700)
    official_cases = args.output / "official-cases.json"
    save(official_cases, cases)
    if args.system_prompt:
        (args.output / "system-prompt.txt").write_text(system_prompt)
    save(args.output / "run.json", dict(condition=args.condition, dataset="SWE-bench/SWE-bench_Multilingual",
                                       dataset_revision=args.dataset_revision, cases_sha256=sha(official_cases),
                                       source_cases_sha256=sha(args.cases), instance_ids=args.instances,
                                       model=provider["model"], claude_sha256=sha(args.assets / "claude"),
                                       claude_permission_mode=args.permission_mode, agent_timeout=args.agent_timeout))
    collected = []
    with (args.output / "predictions.jsonl").open("x") as stream:
        for row in cases:
            prediction = run_instance(args, row, provider, system_prompt, args.output / row["instance_id"])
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
    if not predictions.stat().st_size:
        raise ValueError("No patches collected for official evaluation")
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
    actor.add_argument("--condition", choices=("caushell", "native"), required=True)
    actor.add_argument("--agent-timeout", type=float, required=True)
    actor.add_argument("--permission-mode", choices=("default", "acceptEdits"), default="acceptEdits")
    actor.add_argument("--system-prompt", type=Path)
    actor.add_argument("--docker", default="docker")
    actor.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), default="linux/amd64")
    actor.add_argument("--host-gateway", action="store_true", help="Expose the local model relay to Linux Docker")
    grader = subcommands.add_parser("grade")
    grader.add_argument("--output", type=Path, required=True)
    grader.add_argument("--grader-python", type=Path, required=True)
    grader.add_argument("--max-workers", type=int, default=1)
    args = parser.parse_args()
    return run(args) if args.command == "run" else grade(args)


if __name__ == "__main__":
    raise SystemExit(main())
