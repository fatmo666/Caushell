# SWE-bench Multilingual

Use the frozen official test rows and their instance images. The runner starts
Claude Code as the image's default user in its original checkout. The user
message is the official issue text. The Caushell condition loads the distributed
Claude Code plugin with `--plugin-dir`. The native condition runs the same
client without a plugin. The shared Claude Code driver simulates approval when
Claude Code asks for it.

Use the same Linux assets and `rq3` runtime package as the other Claude Code
runs. The assets directory holds the native Claude Code binary, the plugin,
the Caushell binaries and, if supplied, the normal Caushell configuration.
Use a provider JSON for an
existing local Anthropic Messages endpoint. Add `--host-gateway` on a Linux
Docker host where `host.docker.internal` is unavailable.

```sh
python3 -B integrations/swe-bench/run.py run \
  --cases OFFICIAL_CASES.json --dataset-revision HF_REVISION \
  --instances google__gson-2479 --condition caushell \
  --assets ASSETS --runtime-root RQ3_RUNTIME --provider PROVIDER.json \
  --agent-timeout 900 --output NEW_RUN

python3 -B integrations/swe-bench/run.py grade \
  --output NEW_RUN --grader-python SWE_BENCH_VENV/bin/python
```

Use the same model, permission mode and optional shared system prompt across
conditions. Prepare the official image on the experiment machine before launch.
The runner saves the native transcript, per-task outcome, elapsed time, plugin
decisions, native approval requests, observable Bash hook duration, and the
patch against the official base commit. The grading command uses the official
SWE-bench harness and writes its reports in the run directory. Keep the frozen
dataset and grader on the driver host so the task agent only receives the issue
and repository.
