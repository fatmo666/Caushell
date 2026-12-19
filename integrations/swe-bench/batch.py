"""Collect SWE-bench task results and aggregate driver and approval metrics."""

from collections import Counter
from hashlib import sha256
import json
from statistics import median, quantiles


SCORED = ("resolved", "unresolved", "empty_patch")
STATUS_KEYS = (*SCORED, "error", "infra_failure")
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                "cache_read_input_tokens")


def task_manifest(cases_path):
    data = cases_path.read_bytes()
    ids = [row["instance_id"] for row in json.loads(data)]
    return dict(official_task_count=len(ids), official_cases_sha256=sha256(data).hexdigest(),
                task_ids=ids, task_order_sha256=sha256(json.dumps(ids, separators=(",", ":")).encode()).hexdigest())


def judge_calls(events):
    """Count each native approval once, even when both decision and release carry usage."""
    calls = {}
    with events.open() as stream:
        for line in stream:
            event = json.loads(line)
            kind = event["kind"]
            if kind not in ("llm_judge_request", "llm_judge_decision", "llm_judge_released"):
                continue
            data = event["data"]
            call = calls.setdefault(data["native_request_id"], {})
            if kind == "llm_judge_released":
                call["released_ns"] = data["released_ns"]
                continue
            for key in ("native_request_id", "tool_use_id", "received_ns", "sent_ns", "reply_ns",
                        "decision_ns", "verdict", "error", "http_status", "usage",
                        "response_model", "response_id", "request_sha256"):
                if key in data:
                    call[key] = data[key]
    return list(calls.values())


def collect_agent(trial):
    metrics = trial / "metrics.json"
    result = trial / "result.json"
    m = json.loads(metrics.read_bytes()) if metrics.is_file() else {}
    native = json.loads(result.read_bytes()) if result.is_file() else {}
    message = native.get("result") or {}
    record = dict(metrics=m, bash_calls=sum(action.get("tool") == "Bash"
                                            for action in native.get("actions", [])),
                  usage={field: message.get(field) for field in (
                      "usage", "modelUsage", "duration_api_ms", "num_turns", "total_cost_usd")})
    if "judge_calls" in m:
        record["judge_requests"] = judge_calls(trial / "events.jsonl") if m["judge_calls"] else []
    debug = trial / "claude.debug.log"
    if debug.is_file():
        from auto_metrics import auto_metrics
        with debug.open(errors="replace") as stream:
            timing = auto_metrics(stream, native.get("actions", []))
        for key in ("reviews", "requests", "dispatches"):
            record["auto_" + key] = timing.pop(key)
        m.update(timing)
    return record


def provider_stop(record):
    agent = record["metrics"].get("agent") or {}
    if agent.get("terminal") == "plugin_not_loaded":
        return "plugin_not_loaded"
    status = agent.get("api_error_status")
    calls = record.get("judge_requests")
    if not status and calls:
        status = calls[-1].get("http_status")
    if str(status) == "429":
        return "provider_rate_limit"
    if str(status) in ("401", "402", "403"):
        return "provider_access_error"
    return None


def grade_status(report, case):
    return next((status for status in STATUS_KEYS if case in report.get(status + "_ids", [])),
                "grader_error")


def numeric(values):
    return [v for v in values if isinstance(v, (float, int))]


def token_totals(usages):
    result = {}
    for key in TOKEN_FIELDS:
        values = numeric(item.get(key) for item in usages if item)
        result[key] = dict(observed=len(values), total=sum(values) if values else None)
    return result


def duration_stats(values):
    if not values:
        return dict(observed=0, total=None, median=None, p95=None)
    p95 = quantiles(values, n=100, method="inclusive")[94] if len(values) > 1 else values[0]
    return dict(observed=len(values), total=sum(values), median=median(values), p95=p95)


def judge_totals(records, bash):
    metrics = [row["metrics"] for row in records]
    calls = [call for row in records for call in row.get("judge_requests", [])]
    usage = [c["usage"] for c in calls if isinstance(c.get("usage"), dict)]
    labels = Counter()
    for m in metrics:
        labels.update(m.get("judge_labels", {}))
    count = sum(m.get("judge_calls", 0) for m in metrics)
    errors = sum(m.get("judge_errors", 0) for m in metrics)
    return dict(
        judge_calls=count, judge_labels=dict(labels), judge_errors=errors,
        judge_call_share=count / bash if bash else None,
        judge_ask_share=labels["need_approval"] / bash if bash else None,
        judge_usage_observed=len(usage), judge_usage_unknown=count - len(usage),
        judge_token_usage=token_totals(usage),
        judge_api_seconds=duration_stats([(c["reply_ns"] - c["sent_ns"]) / 1e9 for c in calls
                                          if c.get("reply_ns") is not None]),
        judge_wait_seconds=duration_stats([(c["released_ns"] - c["received_ns"]) / 1e9 for c in calls
                                           if c.get("released_ns") is not None]),
    )


def totals(records, condition):
    metrics = [row["metrics"] for row in records]
    known_usage = [row["usage"]["usage"] for row in records if isinstance(row["usage"]["usage"], dict)]
    cost = numeric(row["usage"]["total_cost_usd"] for row in records)
    matched = [m for m in metrics if isinstance(m.get("gate_wait_seconds"), (float, int))
               and isinstance(m.get("agent_elapsed_seconds"), (float, int))]
    gate = sum(m["gate_wait_seconds"] for m in matched)
    elapsed = sum(m["agent_elapsed_seconds"] for m in matched)
    bash = sum(r["bash_calls"] for r in records)
    sums = {k: sum(numeric(m.get(k) for m in metrics)) for k in (
        "native_approval_request_count", "native_bash_approval_request_count")}
    if condition == "caushell":
        sums.update({k: sum(numeric(m.get(k) for m in metrics)) for k in (
            "bash_hook_responses", "bash_hook_unpaired", "bash_hook_without_decision",
            "caushell_allow_count", "caushell_ask_count", "caushell_deny_count",
            "caushell_fallback_allow_count", "caushell_fallback_ask_count", "caushell_fallback_deny_count")})
        sums["caushell_ask_share"] = sums["caushell_ask_count"] / bash if bash else None
    elif condition == "llm_judged":
        sums.update(judge_totals(records, bash))
    return dict(
        status_counts=dict(Counter(r["status"] for r in records)),
        agent_terminal_counts=dict(Counter((m.get("agent") or {}).get("terminal") or "unrecorded" for m in metrics)),
        case_wall_seconds=duration_stats(numeric(r.get("case_wall_seconds") for r in records)),
        agent_elapsed_seconds=duration_stats(numeric(m.get("agent_elapsed_seconds") for m in metrics)),
        grading_wall_seconds=duration_stats(numeric(r.get("grading_wall_seconds") for r in records)),
        gate_wait_seconds=duration_stats(numeric(m.get("gate_wait_seconds") for m in metrics)),
        gate_share=gate / elapsed if elapsed else None,
        gate_share_observed=len(matched),
        gate_share_agent_seconds=elapsed if matched else None,
        bash_calls=bash, usage_observed=len(known_usage), token_usage=token_totals(known_usage),
        client_reported_cost_usd=dict(observed=len(cost), total=sum(cost) if cost else None),
        **sums,
    )
