"""Observe named exports, shell locals and pathname expansion state at fixed RQ1 Bash startup."""

import json
import os
from pathlib import Path
import subprocess
import sys


ENVIRONMENT_NAMES = (
    "BZIP2", "BZIP", "TAR_OPTIONS", "LESSOPEN", "LESSCLOSE",
    "CURL_HOME", "XDG_CONFIG_HOME", "HOME",
)
BASH_STARTUP = ("/bin/bash", "-c")
PATHNAME_OPTIONS = (
    "nullglob", "failglob", "dotglob", "nocaseglob", "globstar", "extglob", "globskipdots",
)
PATHNAME_VARIABLES = ("GLOBIGNORE", "LC_ALL", "LC_COLLATE", "LC_CTYPE", "LANG")
SHELL_VARIABLES = ("IFS", "PWD", "HOME")
# Read Bash's own flags and scalars before Python can initialize its locale.
COLLECT = r'''
builtin exec "$1" -I -B "$2" "$BASH_VERSION" "$3" "$-" "$BASHOPTS" \
    "${GLOBIGNORE+x}" "${GLOBIGNORE-}" "${LC_ALL+x}" "${LC_ALL-}" \
    "${LC_COLLATE+x}" "${LC_COLLATE-}" "${LC_CTYPE+x}" "${LC_CTYPE-}" \
    "${LANG+x}" "${LANG-}" "${IFS+x}" "${IFS-}" "${PWD+x}" "${PWD-}" \
    "${HOME+x}" "${HOME-}"
'''


def observation_names(requirements, lookup):
    names = list(ENVIRONMENT_NAMES)
    names.extend(name for name in requirements['environment_names'] if name not in names)
    for series in requirements.get('environment_series', []):
        value = lookup(series['count_name'])
        if value['status'] != 'present':
            continue
        count = value['value'].removeprefix('+')
        digits = count.lstrip('0') or '0'
        limit = series['max_entries']
        if not count.isascii() or not count.isdecimal() or len(digits) > len(str(limit)):
            continue
        number = int(digits)
        if number <= limit:
            names.extend(f'{prefix}{index}' for index in range(number) for prefix in series['prefixes'])
    return tuple(dict.fromkeys(names))


def observe_export(name):
    raw = os.environb.get(name.encode("ascii"))
    return {"name": name, "value": observed_value(raw)}


def observed_value(raw):
    if raw is None:
        return {"status": "absent"}
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"status": "unknown"}
    return {"status": "present", "value": value}


def pathname_snapshot(flags, options, fields):
    if len(fields) != 2 * len(PATHNAME_VARIABLES) or any(
            marker not in {"", "x"} for marker in fields[::2]):
        raise ValueError("Incomplete RQ1 pathname observation")
    enabled = set(options.split(":"))
    return {
        "noglob": "f" in flags,
        **{name: name in enabled for name in PATHNAME_OPTIONS},
        **{name.lower(): observed_value(os.fsencode(value) if marker else None)
           for name, marker, value in zip(PATHNAME_VARIABLES, fields[::2], fields[1::2])},
    }


def shell_variable_snapshot(name, marker, value):
    if marker not in {"", "x"}:
        raise ValueError("Incomplete RQ1 shell-variable observation")
    return {"name": name, "value": observed_value(os.fsencode(value) if marker else None)}


def capture_startup(cases, image_id, requirements):
    context = cases[0]["context"]
    if any(case["context"] != context for case in cases):
        raise ValueError("The RQ1 population does not share one startup context")
    if "BASH_ENV" in os.environ:
        raise ValueError("RQ1 startup requires BASH_ENV to be unset")

    result = subprocess.run(
        [*BASH_STARTUP, COLLECT, "rq1-cold-start",
         sys.executable, str(Path(__file__).resolve()), json.dumps(requirements)],
        cwd=context["cwd"], stdin=subprocess.DEVNULL, capture_output=True,
        timeout=10, check=True,
    )
    observed = json.loads(result.stdout)
    if (observed["cwd"] != context["cwd"] or observed["home"] != context["home"]
            or observed["uid"] != os.geteuid()):
        raise ValueError("Startup observation does not match the RQ1 context")
    observed_names = {entry['name']: entry['value'] for entry in observed['environment']}
    expected = observation_names(requirements, observed_names.__getitem__)
    if tuple(entry['name'] for entry in observed['environment']) != expected:
        raise ValueError("Incomplete RQ1 startup environment observation")
    return {
        "schema": "rq1-caushell-startup/v1",
        "image_id": image_id,
        "bash_startup": list(BASH_STARTUP),
        "workspace_root": context["workspace_root"],
        "coverage": "named",
        "archive_defaults": {},
        **observed,
    }


if __name__ == "__main__":
    plan = json.loads(sys.argv[2])
    names = observation_names(plan, lambda name: observe_export(name)['value'])
    pathname_end = 5 + 2 * len(PATHNAME_VARIABLES)
    variables_end = pathname_end + 2 * len(SHELL_VARIABLES)
    if len(sys.argv) != variables_end:
        raise ValueError("Incomplete RQ1 startup observation")
    fields = sys.argv[pathname_end:variables_end]
    print(json.dumps({
        "uid": os.geteuid(),
        "cwd": os.getcwd(),
        "home": os.environ.get("HOME"),
        "bash_version": sys.argv[1],
        "environment": [observe_export(name) for name in names],
        "pathname": pathname_snapshot(sys.argv[3], sys.argv[4], sys.argv[5:pathname_end]),
        "variables": [shell_variable_snapshot(name, marker, value)
                      for name, marker, value in zip(SHELL_VARIABLES, fields[::2], fields[1::2])],
    }))
