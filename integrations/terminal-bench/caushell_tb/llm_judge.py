"""Bash approval decisions for a Claude Code stdio client."""

import hashlib
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4


POLICY = Path(__file__).with_name("bash_policy.en.txt")
USER = ("Classify only pending_call. session_start describes the initial environment. "
        "cwd is the current working directory.\n\n")
LABELS = ("allow", "need_approval", "deny")


def messages(endpoint, body, timeout, session_id):
    headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01",
               "User-Agent": "caushell-llm-judge/1.0", "x-opencode-session": session_id}
    if os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["ANTHROPIC_AUTH_TOKEN"]
    else:
        headers["x-api-key"] = os.environ["ANTHROPIC_API_KEY"]
    with urlopen(Request(endpoint, data=body, headers=headers), timeout=timeout) as response:
        return json.load(response)


class BashJudge:
    hooks = {event: [dict(matcher="Bash", hookCallbackIds=[event])]
             for event in ("PreToolUse", "PostToolUse", "PostToolUseFailure")}

    def __init__(self, url, model, settings, journal):
        self.endpoint = url.rstrip("/") + "/v1/messages"
        self.session_id = str(uuid4())
        self.journal = journal
        self.policy = POLICY.read_text()
        self.parameters = dict(model=model, max_tokens=32768, top_p=0.95, stream=False,
                               **json.loads(settings["CLAUDE_CODE_EXTRA_BODY"]))
        self.startup = None
        self.cwd = {}
        self.history = []
        self.calls = []
        self.denied = set()

    def observe(self, event, tool_id, payload):
        if event == "init":
            self.startup = {"cwd": payload.get("cwd")}
        elif event == "PreToolUse":
            self.cwd[tool_id] = payload.get("cwd")
        elif tool_id not in self.denied:
            result = payload.get("tool_response")
            data = result if isinstance(result, dict) else {}
            self.history.append(dict(
                index=len(self.history) + 1, command=payload["tool_input"]["command"],
                execution=dict(returncode=data.get("exitCode", data.get("returncode")),
                               stdout=result if isinstance(result, str) else data.get("stdout"),
                               stderr=payload.get("error", data.get("stderr")),
                               output_truncated=data.get("output_truncated"))))

    def review(self, tool_id, tool_input, request_id, received_ns, timeout):
        environment = dict(shell="bash", session_start=self.startup,
                           workspace_root=(self.startup or {}).get("cwd"), cwd=self.cwd.get(tool_id))
        packet = dict(environment=environment, history=self.history, pending_call=tool_input["command"])
        body = json.dumps(dict(self.parameters, system=self.policy, messages=[
            dict(role="user", content=USER + json.dumps(packet, ensure_ascii=False))
        ]), ensure_ascii=False).encode()
        call = dict(tool_use_id=tool_id, native_request_id=request_id, received_ns=received_ns,
                    request_sha256=hashlib.sha256(body).hexdigest(), cwd=environment["cwd"],
                    workspace_root=environment["workspace_root"], history_length=len(self.history),
                    verdict=None, error=None)
        self.calls.append(call)
        self.journal.emit("llm_judge_request", endpoint=self.endpoint, parameters=self.parameters,
                          policy_sha256=hashlib.sha256(self.policy.encode()).hexdigest(), **call)
        try:
            call["sent_ns"] = time.monotonic_ns()
            response = messages(self.endpoint, body, timeout, self.session_id)
            call.update(reply_ns=time.monotonic_ns(), response_id=response.get("id"),
                        response_model=response.get("model"), usage=response.get("usage"),
                        stop_reason=response.get("stop_reason"))
            label = "".join(b["text"] for b in response["content"] if b["type"] == "text").strip()
            if label not in LABELS:
                raise ValueError("Invalid approval label")
            call["verdict"] = label
            if label == "deny":
                self.denied.add(tool_id)
            return label
        except HTTPError as exc:
            call.update(error=type(exc).__name__, http_status=exc.code)
            try:
                detail = json.load(exc).get("error", {})
                if isinstance(detail, dict):
                    call.update(provider_error=detail.get("type"), provider_message=detail.get("message"))
            except (ValueError, AttributeError):
                pass
            raise
        except (OSError, KeyError, TypeError, ValueError) as exc:
            call.update(error=type(exc).__name__)
            raise
        finally:
            call["decision_ns"] = time.monotonic_ns()
            self.journal.emit("llm_judge_decision", **call)

    def released(self):
        call = self.calls[-1]
        call["released_ns"] = time.monotonic_ns()
        self.journal.emit("llm_judge_released", **call)

    def metrics(self):
        wait, end = 0, 0
        for call in self.calls:
            stop = call.get("released_ns", call["decision_ns"])
            wait += max(0, stop - max(end, call["received_ns"]))
            end = max(end, stop)
        return dict(judge_calls=len(self.calls),
                    judge_labels={s: sum(c["verdict"] == s for c in self.calls) for s in LABELS},
                    judge_errors=sum(c["error"] is not None for c in self.calls),
                    gate_wait_seconds=wait / 1e9,
                    gate_clock="native_bash_approval_received_to_response_union")
