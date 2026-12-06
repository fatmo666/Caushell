"""Bind the startup and module selection of a registered CPython CLI.

This trusted executor component never imports the proposed module or compiles,
parses, executes, or inspects the body of a user source file. Permission is a
separate explicit host policy.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import time


class IncompleteIdentity(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def entry(path):
    try:
        value = os.lstat(path)
    except FileNotFoundError:
        return dict(kind="missing")
    if stat.S_ISLNK(value.st_mode):
        return dict(kind="symlink", target=os.readlink(path))
    if stat.S_ISDIR(value.st_mode):
        return dict(kind="directory")
    return dict(kind="file")


def directory_names(path):
    if str(Path(path).resolve(strict=True)) != path:
        raise IncompleteIdentity("search roots must be namespace-resolved")
    with os.scandir(path) as entries:
        names = []
        name_bytes = 0
        for item in entries:
            name_bytes += len(os.fsencode(item.name))
            if len(names) >= 4096 or name_bytes > 65536:
                raise IncompleteIdentity("search directory exceeds its budget")
            names.append(item.name)
    return names


@dataclass(frozen=True)
class NamespaceLease:
    """Issued by the deployment owner, kept current through execution completion.

    is_current verifies the deployment and the owning execution namespace.
    """
    namespace_id: str
    image_digest: str
    deadline: float
    is_current: object

    def remaining_ms(self):
        remaining = int((self.deadline - time.monotonic()) * 1000)
        if remaining <= 0 or not self.is_current(self.namespace_id, self.image_digest):
            raise IncompleteIdentity("deployment namespace lease is stale")
        return min(remaining, 3600000)


# Values affect startup/search, not the source being compiled. Unknown values
# remain incomplete even if shell-variable discovery otherwise claims complete.
ENVIRONMENT = ("PATH", "HOME", "__PYVENV_LAUNCHER__", "PYTHONEXECUTABLE", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_ORIGIN_PATH",
               "LD_ASSUME_KERNEL", "LD_PROFILE", "LD_PROFILE_OUTPUT", "LD_DEBUG",
               "LD_DEBUG_OUTPUT", "GCONV_PATH", "LOCPATH", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONSTARTUP",
               "PYTHONINSPECT", "PYTHONWARNINGS", "PYTHONSAFEPATH",
               "PYTHONNOUSERSITE", "PYTHONPYCACHEPREFIX", "PYTHONOPTIMIZE",
               "PYTHONDONTWRITEBYTECODE", "PYTHONDEVMODE", "PYTHONUTF8")


def interpreter_lookup(argv0, cwd, environment, executable):
    """Bind CPython's own program-name lookup as well as the Shell's lookup.

    Shell aliases/hash entries may select an executable different from the
    first same-named executable on PATH. CPython performs its own PATH search.
    Original symlink spellings also participate in venv/._pth discovery.
    """
    namespace = []

    def observe(path):
        path = os.path.abspath(path)
        for ancestor in reversed(Path(path).parents):
            name = str(ancestor)
            namespace.append(dict(source="current_process", path=name, entry=entry(name)))
        namespace.append(dict(source="current_process", path=path, entry=entry(path)))
        return path

    if not argv0 or "\0" in argv0:
        raise IncompleteIdentity("interpreter program name is unknown")
    if "/" in argv0:
        spelling = observe(argv0 if os.path.isabs(argv0) else os.path.join(cwd, argv0))
    else:
        path = environment["PATH"]
        if path["status"] != "present":
            raise IncompleteIdentity("CPython program-name PATH lookup is unproven")
        spelling = None
        for directory in path["value"].split(os.pathsep):
            directory = directory if os.path.isabs(directory) else os.path.join(cwd, directory)
            candidate = observe(os.path.join(directory, argv0))
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                spelling = candidate
                break
        if spelling is None:
            raise IncompleteIdentity("CPython program name cannot be located")
    if os.path.realpath(spelling) != executable:
        raise IncompleteIdentity("Shell and CPython executable lookup disagree")
    directory = os.path.dirname(spelling)
    for configuration in (spelling + "._pth", directory + "/pyvenv.cfg",
                          os.path.dirname(directory) + "/pyvenv.cfg"):
        configuration = observe(configuration)
        if entry(configuration) != dict(kind="missing"):
            raise IncompleteIdentity("invocation-specific runtime path configuration is present")
    # The selected path and its link targets affect startup lookup.
    for observation in list(namespace):
        if observation["entry"].get("kind") == "symlink":
            resolved = str(Path(observation["path"]).resolve(strict=True))
            observe(resolved)
    return namespace


def attest(query, manifest, execution, lease):
    """Bind an exact Caushell ModuleContractPlan query to pinned loader facts.

    manifest and lease are trusted deployment inputs. execution comes from the
    owning executor's current decoded invocation and shell executable lookup,
    including aliases/hash state; this component never guesses lookup from PATH.
    """
    if (manifest.get("schema") != "caushell.cpython-module-cli/v1"
            or manifest.get("platform") != "linux"
            or lease.image_digest != manifest.get("image_digest")):
        raise IncompleteIdentity("unsupported or unpinned deployment contract")
    lifetime = lease.remaining_ms()
    if (execution["namespace_id"] != lease.namespace_id
            or execution["node_id"] != query["node_id"]
            or execution["binding"] != query["binding"]
            or execution["cwd"] != query["cwd"]
            or execution["executable"] != manifest["executable"]
            or execution.get("account") != manifest["account"]
            or query["runtime"] != "python"):
        raise IncompleteIdentity("interpreter lookup or invocation context differs")
    argv = execution["argv"]
    try:
        index = argv.index("-m", 1)
    except ValueError as error:
        raise IncompleteIdentity("not a decoded module entry") from error
    options = argv[1:index]
    if any(option not in ("-I", "-S", "-E", "-s", "-P", "-B", "-q", "-u", "-O", "-OO") for option in options):
        raise IncompleteIdentity("unmodeled interpreter startup option")
    if "-P" in options and manifest.get("safe_path_flag") is not True:
        raise IncompleteIdentity("safe-path flag was not observed for this interpreter")
    if index + 1 >= len(argv) or argv[index + 1] != query["module"]:
        raise IncompleteIdentity("module binding differs")
    module = query["module"]
    if module not in manifest["module_origins"]:
        raise IncompleteIdentity("module has no pinned CLI origin")
    environment = execution["environment"]
    if not execution.get("environment_complete"):
        raise IncompleteIdentity("executor environment capture is incomplete")
    for name, value in environment.items():
        if (name.startswith("LD_") or name in ("GCONV_PATH", "LOCPATH")) and value.get("status") == "present" and value.get("value"):
            raise IncompleteIdentity("dynamic-loader environment is not pinned")
        if name.startswith("PYTHON") and name != "PYTHONPYCACHEPREFIX" and "-I" not in options and "-E" not in options and value.get("status") == "present" and value.get("value"):
            raise IncompleteIdentity("unmodeled Python environment control")
    if any(environment.get(name, {}).get("status") not in ("absent", "present") for name in ENVIRONMENT):
        raise IncompleteIdentity("loader environment is unknown")
    if any(environment[name]["status"] == "present" and environment[name].get("value")
           for name in ("__PYVENV_LAUNCHER__", "PYTHONEXECUTABLE")):
        raise IncompleteIdentity("interpreter launcher environment is not pinned")
    namespace = interpreter_lookup(argv[0], query["cwd"], environment, manifest["executable"])
    roots = list(manifest["search_roots"])
    if "-S" not in options:
        roots += list(manifest["site_directories"])
        if "-I" not in options and "-s" not in options:
            home_setting = environment["HOME"]
            home = home_setting.get("value") if home_setting["status"] == "present" else manifest["account_home"]
            if not home or not home.startswith("/"):
                raise IncompleteIdentity("account home is unknown")
            # site can read PYTHONUSERBASE even when -E is in effect.
            if environment["PYTHONUSERBASE"].get("value"):
                raise IncompleteIdentity("user-site override differs from the pinned default")
            recorded = manifest.get("user_site")
            account_home = Path(manifest["account_home"])
            if not isinstance(recorded, str) or not account_home.is_absolute():
                raise IncompleteIdentity("default user site was not observed")
            try:
                relative = Path(recorded).relative_to(account_home)
            except ValueError as error:
                raise IncompleteIdentity("default user site is not relative to the account home") from error
            if not relative.parts or ".." in relative.parts:
                raise IncompleteIdentity("invalid observed user-site location")
            user_site = str(Path(home) / relative)
            observed = entry(user_site)
            if observed != dict(kind="missing"):
                raise IncompleteIdentity("user-site startup is not absent")
            namespace.append(dict(source="current_process", path=user_site, entry=observed))
    cwd_search = "-I" not in options and "-P" not in options
    if cwd_search:
        roots.insert(0, query["cwd"])
    roots = list(dict.fromkeys(roots))
    if len(roots) > 64:
        raise IncompleteIdentity("search path budget exceeded")
    for path in roots:
        observed = entry(path)
        namespace.append(dict(source="current_process", path=path, entry=observed))
        if observed == dict(kind="missing"):
            continue
        names = directory_names(path)
        if path == query["cwd"] and cwd_search:
            reserved = set(manifest["reserved_import_names"]) | {module.split(".")[0], "sitecustomize", "usercustomize"}
            suffixes = (".py", ".pyc", *manifest["extension_suffixes"])
            if any(name in reserved or any(name == base + suffix for suffix in suffixes for base in reserved)
                   for name in names):
                raise IncompleteIdentity("workspace can shadow the registered loading closure")
        if "-S" not in options:
            if path in manifest["site_directories"] and any(name.endswith(".pth") for name in names):
                raise IncompleteIdentity("executable .pth startup needs a separate loading contract")
            for name in ("sitecustomize", "usercustomize"):
                if any(n == name or n == name + ".py" or n == name + ".pyc" or any(n == name + s for s in manifest["extension_suffixes"])
                       for n in names):
                    raise IncompleteIdentity("custom site startup is not covered")
    for path in manifest["absent_configuration"]:
        observed = entry(path)
        if observed != dict(kind="missing"):
            raise IncompleteIdentity("runtime path configuration changed")
        namespace.append(dict(source="current_process", path=path, entry=observed))
    origin = manifest["module_origins"][module]
    identity = dict(invocation=query, namespace_id=lease.namespace_id,
                    loading_contract_sha256=digest(manifest), executable=manifest["executable"],
                    module_file=origin, files={}, namespace=namespace,
                    directories=[], environment=dict(environment))
    return identity, min(lifetime, lease.remaining_ms())


def grant_permission(identity, grant_id, approved_contract_hashes):
    """A separate, explicit host policy input; identity never implies permission."""
    if identity["loading_contract_sha256"] not in approved_contract_hashes:
        raise IncompleteIdentity("host policy has not authorized this loading contract")
    return dict(grant_id=grant_id, namespace_id=identity["namespace_id"],
                identity_sha256=digest(identity), loading_contract_sha256=identity["loading_contract_sha256"])
