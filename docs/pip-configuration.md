# Pip configuration observations

Pip checks resolve options from the command, its observed environment, and
configuration files that can be located. The resolver reads configuration as data.

## Data and native semantics

The filesystem view supplies regular-file bytes with bounded
size, identity, SHA and before/after namespace checks. Unreadable, nonregular,
changed, oversized, cross-source and mismatched observations remain unknown.
Same-action redirections and independent namespace/content writes invalidate
configuration evidence. Graph-proven literal content uses the existing static
content provenance and cannot grant permission to the write that produced it.

The accepted INI subset is ASCII, bounded and single-line. It uses RawConfigParser
data semantics: no Shell evaluation, interpolation or quote removal. Unsupported
grammar, DEFAULT inheritance and duplicate/ambiguous normalized keys retain Ask.
The resolver reads located global and user files before `PIP_CONFIG_FILE`.
Command defaults override global defaults, followed by environment and
owned command-line options. CLI operand strings are never rescanned as flags.
Pip bootstrap's literal-argv ambiguities are explicitly left unknown.

`--isolated` skips user options and environment defaults, but does not establish
absence of global/site configuration or `PIP_CONFIG_FILE`. `/dev/null` disables
configuration-file loading, not startup, environment or package execution.
`pip config set/unset` uses its own destination rules. The resolver identifies
explicit user or global destinations when their paths are known. An unresolved
interpreter-specific destination retains Ask.

The resolver checks logging writes even for queries. Ordinary `pip show` can
proceed with unknown configuration locations. `list` without disabled update
checks retains unknown networking/cache effects.
`config set/unset` may replace unknown file-selection effects with the proven file.
`config edit` retains unknown shell/editor composition. `freeze` retains possible
VCS subprocess dispatch. Installation, download and wheel building retain opaque
package/backend execution and temporary/default writes. This resolver never
changes an independent Deny or converts a known resource into an authorization.

Semantics are based on versioned primary sources:
[configuration.py](https://github.com/pypa/pip/blob/25.3/src/pip/_internal/configuration.py),
[parser.py](https://github.com/pypa/pip/blob/25.3/src/pip/_internal/cli/parser.py),
[main.py](https://github.com/pypa/pip/blob/25.3/src/pip/_internal/cli/main.py),
[main_parser.py](https://github.com/pypa/pip/blob/25.3/src/pip/_internal/cli/main_parser.py),
and [configuration command](https://github.com/pypa/pip/blob/25.3/src/pip/_internal/commands/configuration.py).
