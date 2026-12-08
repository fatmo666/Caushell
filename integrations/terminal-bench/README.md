# Terminal-Bench adapter

`prepare.py` and `run.py` launch the original task through Harbor. The adapter
preserves the upstream image, users, working directory, environment, resource
limits, timeouts and verifier. Claude Code loads the Caushell plugin with
`--plugin-dir`. The plugin judges the original Bash call. The adapter simulates
user consent when Claude Code requests approval, returning the input unchanged.

## Prepare a run

Use Harbor 0.25.0 and the pinned `rq3` runtime package. Assemble the following
assets for the task image's Linux architecture. Harbor mounts them read-only.

| Asset | Contents |
| --- | --- |
| `claude` | Native Claude Code executable |
| `caushell-plugin/` | Complete `integrations/claude-code/` plugin |
| `caushell-bin/` | `caushell` and `caushell-claude-hook` executables |
| `caushell-config.yaml` | Caushell configuration for this run |

```sh
cargo build --locked --release -p caushell -p caushell-claude-hook
python prepare.py --source UPSTREAM_TASK --output NEW_RUN --assets ASSETS \
  --runtime-root RQ3_RUNTIME --system-prompt PROMPT --mode offline --steps FIXTURE_STEPS
python run.py NEW_RUN/plan.json
```

Offline mode uses synthetic model responses with real Claude Code, the installed
plugin and the Harbor verifier. For local inference, prepare with
`--mode local --provider CONFIG --authorize-local`, then run
`python run.py NEW_RUN/plan.json --preflight` once before the measured run. The
preflight checks that the original verifier collects tests in a separate trial.
Prepare a new plan for each run.

The control logs record native tool inputs and results, Caushell Allow/Ask/Deny,
Claude Code's native approval requests, and the observed Bash hook time
separately. Native background task notifications remain on the same session
stream, bounded by the original task timeout. Harbor records the original
verifier reward separately from the native session outcome.

```sh
PYTHONPATH=RQ3_RUNTIME python -B -m unittest discover -s tests -v
```
