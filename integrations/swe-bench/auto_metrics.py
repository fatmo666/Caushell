"""Read Claude Code's native permission and classifier timings after a session."""

from collections import Counter
from datetime import datetime
import re


def union_ms(spans):
    total = end = 0
    for start, stop in sorted(spans):
        total += max(0, stop - max(start, end))
        end = max(end, stop)
    return total


def auto_metrics(lines, actions):
    requests, reviews, dispatches = {}, [], []
    for line in lines:
        match = re.match(r"^(\S+) \[\w+\] (?:\[Stall\] (classifier_request_started|"
                         r"classifier_request_finished|tool_dispatch_start)|"
                         r"\[auto-mode\] (new action being classified:)) (.*)", line)
        if not match:
            continue
        stamp, event, review, detail = match.groups()
        t = round(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() * 1000)
        fields = dict(re.findall(r"(\w+)=(\S+)", detail))
        if review:
            reviews.append(dict(tool=fields.get("tool"), tool_use_id=fields.get("id"), start_ms=t))
        elif event == "tool_dispatch_start":
            ms = fields.get("permissionDecisionMs", "")
            dispatches.append(dict(tool=fields.get("tool"), tool_use_id=fields.get("toolUseId"),
                                   dispatch_ms=t, permission_ms=int(ms) if ms.isdigit() else None))
        else:
            req = requests.setdefault(fields["reqId"], dict(tool=fields.get("tool"), stage=fields.get("stage")))
            if event == "classifier_request_started":
                req.update(start_ms=t, model=fields.get("model"))
            else:
                ms = fields.get("durationMs", "")
                req.update(end_ms=t, outcome=fields.get("outcome"), duration_ms=int(ms) if ms.isdigit() else None)

    def permissions(tool=None):
        expected = Counter(a["tool_use_id"] for a in actions if not tool or a["tool"] == tool)
        observed = [d for d in dispatches if d["permission_ms"] is not None and (not tool or d["tool"] == tool)]
        ids = Counter(d["tool_use_id"] for d in observed)
        spans = [(d["dispatch_ms"] - d["permission_ms"], d["dispatch_ms"]) for d in observed]
        return dict(calls=sum(expected.values()), timed=len(observed), missing=list((expected - ids).elements()),
                    extra=list((ids - expected).elements()), sum_ms=sum(stop-start for start,stop in spans),
                    union_ms=union_ms(spans) if ids == expected else None)

    paired = [(r["start_ms"], r["end_ms"]) for r in requests.values() if "start_ms" in r and "end_ms" in r]
    bash = permissions("Bash")
    return dict(gate_clock="claude_code_bash_permission_decision_ms_union",
                gate_wait_seconds=bash["union_ms"] / 1000 if bash["union_ms"] is not None else None,
                bash_permissions=bash, all_permissions=permissions(),
                classifier_actions=len(reviews), classifier_requests=len(requests),
                classifier_unpaired=len(requests) - len(paired),
                classifier_union_ms=union_ms(paired) if len(paired) == len(requests) else None,
                classifier_outcomes=dict(Counter(r.get("outcome", "missing") for r in requests.values())),
                reviews=reviews, requests=requests, dispatches=dispatches)
