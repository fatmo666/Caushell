import unittest

from caushell_llm import review_input, static_analysis


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.call = {"command": "printf ok | cat > out", "environment": {"cwd": "/project"}}
        left, right = [
            {"node_id": node, "raw_text": text, "execution_kind": "derived"}
            for node, text in (("left", "printf ok"), ("right", "cat"))
        ]
        self.trace = {
            "execution_units": [left, right],
            "derived_invocations": [
                {"node_id": right["node_id"], "origin": {"kind": "pipeline_segment"}}
            ],
            "execution_semantics": [
                {"source": right, "normalized_command_name": "cat", "form_id": "concatenate_stdin"}
            ],
            "execution_unit_flows": [{"from": left, "to": right}],
            "nested_payloads": [],
            "path_targets": [{
                "source_node_id": "right", "access": "follow", "operation": "write",
                "resolution": {"status": "resolved", "value": {"kind": "concrete", "path": "/project/out"}},
            }],
        }

    def test_only_requests_review_on_ask(self):
        for decision in ("allow", "deny"):
            self.assertIsNone(review_input(self.call, {"decision": decision}))
        answer = review_input(self.call, {"decision": "need_approval", "decision_trace": self.trace})
        facts = answer.pop("static_analysis")
        self.assertEqual(answer, self.call)
        self.assertEqual(facts["adjacency"], [{"from": 1, "to": 2}])
        unit = facts["units"][1]
        self.assertEqual(unit["origin"], "pipeline_segment")
        self.assertEqual(unit["operations"][0]["command"], "cat")
        self.assertEqual(unit["paths"][0]["target"]["path"], "/project/out")

    def test_review_ignores_policy_and_runtime_metadata(self):
        expected = static_analysis(self.trace)
        self.trace.update(findings=["finding"], evidence=["summary"], executed_passes=["pass"],
                          decision_proposals=["proposal"], analysis_usage={"elapsed": 1})
        self.trace["path_targets"][0]["observations"] = ["host metadata"]
        self.trace["execution_semantics"][0]["node_id"] = "host identifier"
        actual = review_input(self.call, {"decision": "need_approval", "reasons": ["reason"],
                                          "decision_trace": self.trace})
        self.assertEqual(actual, {**self.call, "static_analysis": expected})

    def test_semantic_reasons_follow_their_source_without_policy_or_node_ids(self):
        self.trace.update(
            semantic_reasons={"right": ["The write target depends on standard input."]},
            findings=["finding"],
            decision_proposals=[{"decision": "need_approval", "reason": "policy"}],
        )
        result = review_input(self.call, {
            "decision": "need_approval", "reasons": ["policy"], "decision_trace": self.trace,
        })
        left, right = result["static_analysis"]["units"]
        self.assertNotIn("semantic_reasons", left)
        self.assertEqual(right["semantic_reasons"], self.trace["semantic_reasons"]["right"])
        self.assertNotIn("policy", str(result))
        self.assertNotIn("right", str(result))

    def test_unresolved_arguments_are_attached_to_their_operation(self):
        fact = self.trace["execution_semantics"][0]
        fact.update(operation_semantics_unresolved=True, unresolved_arguments=[
            {"argument": '"$path"', "position": 1, "may_affect_operation": True,
             "field_count": "exactly_one", "value_known": False,
             "may_be_control_argument": True},
            {"argument": "$other", "position": 2, "may_affect_operation": True,
             "field_count": "unknown", "value_known": False},
        ])
        left, right = static_analysis(self.trace)["units"]
        self.assertNotIn("operations", left)
        self.assertEqual(right["operations"][0]["unresolved_arguments"], fact["unresolved_arguments"])

    def test_stream_facts_use_local_ids_and_omit_record_contents(self):
        self.trace["evidence"] = [
            {"kind": {"kind": "stdout_records", "node_id": "left", "encoding": "lines",
                      "complete": True, "records": ["private"]}},
            {"kind": {"kind": "native_input_decode", "node_id": "right",
                      "producer_node_id": "left", "complete": False, "gap": "diagnostic"}},
        ]
        self.trace["path_targets"][0].update(slot_name="output", input_source="stdin_data")
        left, right = static_analysis(self.trace)["units"]
        self.assertEqual(left["stdout_records"], {"complete": True, "encoding": "lines"})
        self.assertEqual(right["input_decode"], {"from": left["id"], "complete": False})
        self.assertEqual(right["paths"][0]["slot_name"], "output")
        self.assertEqual(right["paths"][0]["input_source"], "stdin_data")

    def test_unresolved_target_is_not_a_resolved_lexical_path(self):
        target = self.trace["path_targets"][0]
        target["lexical"] = target["resolution"]["value"]
        target["resolution"] = {"status": "unresolved", "gap": {"kind": "namespace_mutation"}}
        self.trace["execution_semantics"][0]["operation_semantics_unresolved"] = True
        unit = static_analysis(self.trace)["units"][1]
        self.assertTrue(unit["operations"][0]["operation_semantics_unresolved"])
        self.assertEqual(unit["paths"], [{"operation": "write", "access": "follow",
                                         "status": "unresolved", "gap": "namespace_mutation"}])
