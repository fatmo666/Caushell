"""Project a Caushell check response into the input of a shell reviewer."""


def _operation(fact):
    result = {"command": fact["normalized_command_name"], "form": fact["form_id"]}
    for key in (
        "operation_semantics_unresolved", "unresolved_arguments",
        "state_operations", "shell_job_operations",
        "terminal_session_operations", "database_operations", "network_listeners",
        "payload_mode", "executes_payload", "dispatches_child_command",
        "executes_remote_command", "executes_hook", "executes_imported_package_logic",
        "executes_config_defined_task", "loads_in_process_code", "in_process_code_load_kinds",
        "loads_tool_config", "loads_project_config", "loads_startup_config",
        "mutates_current_shell", "terminates_current_shell", "returns_from_shell_scope",
        "opens_interactive_escape_surface", "interactive_escape_surface_kind",
        "interactive_escape_capabilities", "controls_process", "process_control_action",
        "process_control_target_kind",
    ):
        if fact.get(key):
            result[key] = fact[key]
    if fact.get("opens_interactive_escape_surface"):
        result["interactive_escape_requires_tty"] = fact["interactive_escape_requires_tty"]
    if fact.get("controls_process"):
        result["process_control_broad_target"] = fact["process_control_broad_target"]
    return result


def _path(target):
    resolution = target["resolution"]
    result = {key: target[key] for key in ("operation", "access")}
    for key in ("slot_name", "input_source"):
        if target.get(key):
            result[key] = target[key]
    result["status"] = resolution["status"]
    if resolution["status"] == "resolved":
        value = resolution["value"]
        result["target"] = {key: value[key] for key in (
            "kind", "path", "convention", "roots", "may_escape", "directory", "prefix",
            "variable_name",
        ) if key in value}
    elif resolution["status"] == "unresolved":
        result["gap"] = resolution["gap"]["kind"]
    if target.get("spelling") and target["spelling"] != result.get("target", {}).get("path"):
        result["operand"] = target["spelling"]
    if target.get("metadata_mutation"):
        result["metadata_mutation"] = target["metadata_mutation"]
    if target.get("implicit_incidental_cache"):
        result["implicit_incidental_cache"] = True
    return result


def static_analysis(trace):
    """Use local references for relationships between units of this command."""
    units = {
        item["node_id"]: {"id": n, "text": item["raw_text"], "kind": item["execution_kind"]}
        for n, item in enumerate(trace["execution_units"], 1)
    }
    for invocation in trace["derived_invocations"]:
        unit = units[invocation["node_id"]]
        origin = invocation["origin"]
        unit["origin"] = origin["kind"]
        if origin.get("parent_node_id") in units:
            unit["parent"] = units[origin["parent_node_id"]]["id"]
    for fact in trace["execution_semantics"]:
        unit = units[fact["source"]["node_id"]]
        unit.setdefault("operations", []).append(_operation(fact))

    for item in trace.get("evidence", ()):
        if not isinstance(item, dict):
            continue
        fact = item["kind"]
        unit = units.get(fact.get("node_id"))
        if unit is None:
            continue
        if fact["kind"] == "stdout_records":
            unit["stdout_records"] = {"complete": fact["complete"]}
            if fact.get("encoding"):
                unit["stdout_records"]["encoding"] = fact["encoding"]
        elif fact["kind"] == "native_input_decode":
            unit["input_decode"] = {"complete": fact["complete"]}
            if fact["producer_node_id"] in units:
                unit["input_decode"]["from"] = units[fact["producer_node_id"]]["id"]

    analysis = {"units": list(units.values())}
    for node_id, reasons in trace.get("semantic_reasons", {}).items():
        units.get(node_id, analysis).setdefault("semantic_reasons", []).extend(reasons)
    for edge in trace["execution_unit_flows"]:
        analysis.setdefault("adjacency", []).append({
            side: units[edge[side]["node_id"]]["id"] for side in ("from", "to")
        })
    for target in trace.get("path_targets", ()):
        if target["operation"] in ("workspace_root", "working_directory"):
            continue
        owner = units.get(target["source_node_id"], analysis)
        owner.setdefault("paths", []).append(_path(target))
    for payload in trace["nested_payloads"]:
        analysis.setdefault("nested_payloads", []).append({
            "language": payload["language"], "source": payload["source"],
            "origin": payload["origin"]["kind"], "depth": payload["depth"],
            "resolution": payload["resolution"]["kind"],
        })
    return analysis


def review_input(call, response):
    """Enrich the reviewer's existing input only when the check asks for approval."""
    if response["decision"] != "need_approval":
        return None
    return {**call, "static_analysis": static_analysis(response["decision_trace"])}
