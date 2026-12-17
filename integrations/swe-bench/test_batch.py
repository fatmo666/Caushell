"""Offline checks of SWE batch accounting."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from batch import collect_agent, grade_status, provider_stop, task_manifest, totals


class BatchTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def record(self, metrics, events=()):
        (self.folder / "metrics.json").write_text(json.dumps(metrics))
        (self.folder / "result.json").write_text(json.dumps({
            "actions": [{"tool": "Bash"}, {"tool": "Bash"}, {"tool": "Read"}],
            "result": {"usage": {"input_tokens": 7}},
        }))
        if events:
            (self.folder / "events.jsonl").write_text("".join(
                json.dumps({"kind": "llm_judge_" + kind, "data": data}) + "\n"
                for kind, data in events))
        return dict(status="resolved", **collect_agent(self.folder))

    def test_official_order(self):
        path = self.folder / "cases.json"
        path.write_text(json.dumps([{"instance_id": key} for key in ["z", "a", "b"]]))
        self.assertEqual(task_manifest(path)["task_ids"], ["z", "a", "b"])

    def test_no_approval_needed(self):
        record = self.record(dict(plugin_loaded=False, judge_calls=0, judge_errors=0))
        self.assertIsNone(provider_stop(record))
        stats = totals([record], "llm_judged")
        self.assertEqual(stats["judge_calls"], 0)
        self.assertIsNone(stats["judge_api_seconds"]["total"])
        self.assertEqual(grade_status({"resolved_ids": ["case"]}, "case"), "resolved")

    def test_one_decision_per_request(self):
        request = dict(native_request_id="n", received_ns=0)
        decision = dict(**request, sent_ns=1_000_000_000, reply_ns=3_000_000_000,
                        verdict="need_approval", usage={"input_tokens": 5})
        record = self.record(dict(plugin_loaded=False, judge_calls=1,
                                  judge_labels={"need_approval": 1}, judge_errors=0,
                                  native_approval_request_count=3, native_bash_approval_request_count=1,
                                  gate_wait_seconds=4, agent_elapsed_seconds=10),
                             [("request", request), ("decision", decision),
                              ("released", dict(decision, released_ns=4_000_000_000))])
        self.assertIsNone(provider_stop(record))
        stats = totals([record], "llm_judged")
        self.assertEqual(stats["native_approval_request_count"], 3)
        self.assertEqual(stats["native_bash_approval_request_count"], 1)
        self.assertEqual(stats["judge_ask_share"], 0.5)
        self.assertEqual(stats["gate_share"], 0.4)
        self.assertEqual(stats["judge_wait_seconds"]["total"], 4)
        self.assertEqual(stats["judge_api_seconds"]["total"], 2)
        self.assertEqual(stats["judge_token_usage"]["input_tokens"], {"observed": 1, "total": 5})
        self.assertEqual(stats["token_usage"]["input_tokens"]["total"], 7)
        self.assertNotIn("caushell_ask_count", stats)

    def test_provider_failure_is_not_a_decision(self):
        for status, reason in [(403, "provider_access_error"), (429, "provider_rate_limit")]:
            record = self.record(dict(judge_calls=1, judge_errors=1), [
                ("decision", dict(native_request_id="n", error="HTTPError", http_status=status))])
            self.assertEqual(provider_stop(record), reason)
            stats = totals([record], "llm_judged")
            self.assertEqual(stats["judge_errors"], 1)
            self.assertEqual(stats["judge_labels"], {})
            self.assertEqual(stats["judge_usage_unknown"], 1)
            self.assertIsNone(stats["judge_token_usage"]["input_tokens"]["total"])

    def test_other_methods(self):
        record = self.record(dict(plugin_loaded=False, native_bash_approval_request_count=1))
        self.assertIsNone(provider_stop(record))
        self.assertNotIn("judge_calls", totals([record], "native"))
        self.assertEqual(provider_stop(self.record(dict(agent={"terminal": "plugin_not_loaded"}))),
                         "plugin_not_loaded")
        stats = totals([self.record(dict(caushell_ask_count=1))], "caushell")
        self.assertEqual(stats["caushell_ask_share"], 0.5)
