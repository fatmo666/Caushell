"""Native stdio protocol fixtures; never connect to a model endpoint."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from caushell_tb import native_loop
from caushell_tb.journal import BufferedJournal


class Model:
    url = 'http://unused.invalid'

    def __init__(self):
        self.stopped = threading.Event()


def bash():
    return dict(type='assistant', message=dict(content=[
        dict(type='tool_use', id='a', name='Bash', input=dict(command='true'))]))


def init():
    return dict(type='system', subtype='init', plugins=[dict(name='caushell-claude')])


def task(subtype, **kwargs):
    if subtype == 'task_started':
        kwargs.setdefault('is_backgrounded', True)
    return dict(type='system', subtype=subtype, task_id='bg-a', tool_use_id='a', session_id='s', **kwargs)


def result(ident, is_error=False):
    return dict(type='result', uuid=ident, session_id='s', is_error=is_error, permission_denials=[])


class NativeBackgroundTests(unittest.TestCase):
    def test_auto_mode_leaves_permissions_to_claude(self):
        command = native_loop.claude_command("s", "model", "auto")
        self.assertEqual(command[command.index("--permission-mode") + 1], "auto")
        self.assertNotIn("--permission-prompt-tool", command)
        self.assertNotIn("--input-format", command)
        manual = native_loop.claude_command("s", "model", "acceptEdits")
        self.assertEqual(manual[manual.index("--permission-prompt-tool") + 1], "stdio")

    def trial(self, messages, timeout=3, model=None, **options):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            fixture = folder / 'native-protocol-fixture.py'
            fixture.write_text('''import json,sys
request=json.loads(sys.stdin.readline())
print(json.dumps(dict(type='control_response',response=dict(request_id=request['request_id'],subtype='success'))),flush=True)
json.loads(sys.stdin.readline())
for row in json.loads(sys.argv[1]):print(json.dumps(row),flush=True)
for line in sys.stdin:pass
''')
            def command_factory(*args):
                return [sys.executable, '-B', str(fixture), json.dumps(messages)], dict(os.environ)
            journal = BufferedJournal(folder / 'events.jsonl')
            try:
                value = native_loop.run(folder, model or Model(), journal, 's', {}, timeout, folder, folder,
                                        options=dict(command_factory=command_factory, **options))
            finally:
                journal.close()
            return value, [json.loads(line) for line in (folder / 'events.jsonl').read_text().splitlines()]

    def test_judge_sees_only_pending_bash_with_real_history_and_cwd(self):
        def hook(event, tid, **data):
            return dict(type="control_request", request_id=event+tid, request=dict(
                subtype="hook_callback", callback_id=event, tool_use_id=tid, input=data))

        def ask(tid, name):
            return dict(type="control_request", request_id=tid, request=dict(
                subtype="can_use_tool", tool_name=name, tool_use_id=tid, input={"command": "pwd"}))

        calls = [dict(type="system", subtype="init", cwd="/project"),
                 hook("PreToolUse", "h", cwd="/project"),
                 hook("PostToolUse", "h", tool_input={"command":"cd src"}, tool_response={"stdout":""}),
                 ask("r", "Read"), hook("PreToolUse", "x", cwd="/project/src"), ask("x", "Bash"),
                 ask("y", "Bash"), ask("z", "Bash"), result("done")]
        settings = dict(CLAUDE_CODE_EXTRA_BODY='{"thinking":{"type":"adaptive"},"output_config":{"effort":"high"}}')
        with patch("caushell_tb.llm_judge.messages") as send:
            send.side_effect = [dict(content=[dict(type="text", text=label)]) for label in
                                ("allow", "need_approval", "deny")]
            value, log = self.trial(calls, llm_judge=True, environment=settings, require_plugin=False)
        self.assertEqual(send.call_count, 3)
        body = json.loads(send.call_args_list[0].args[1])
        self.assertEqual(body["output_config"]["effort"], "high")
        packet = json.loads(body["messages"][0]["content"].split("\n\n", 1)[1])
        self.assertEqual(packet["environment"]["cwd"], "/project/src")
        self.assertEqual(packet["environment"]["workspace_root"], "/project")
        self.assertEqual([a["command"] for a in packet["history"]], ["cd src"])
        self.assertIsNone(json.loads(json.loads(send.call_args_list[1].args[1])["messages"][0]["content"]
                                    .split("\n\n", 1)[1])["environment"]["cwd"])
        self.assertEqual([r["data"]["response"]["behavior"] for r in log if r["kind"]=="native_control_response"],
                         ["allow", "allow", "allow", "deny"])
        self.assertEqual(value["plugin_metrics"]["judge_labels"], dict(allow=1, need_approval=1, deny=1))

    def test_invalid_judge_label_is_not_a_decision(self):
        ask = dict(type="control_request", request_id="a", request=dict(
            subtype="can_use_tool", tool_name="Bash", tool_use_id="a", input={"command":"pwd"}))
        with patch("caushell_tb.llm_judge.messages", return_value=dict(content=[])):
            value, log = self.trial([ask], llm_judge=True, require_plugin=False,
                                    environment=dict(CLAUDE_CODE_EXTRA_BODY='{}'))
        self.assertEqual(value["terminal"], "judge_error")
        self.assertEqual(value["plugin_metrics"]["judge_errors"], 1)
        self.assertNotIn("native_control_response", [r["kind"] for r in log])

    def test_turn_result_waits_for_background_notification_and_followup_result(self):
        value, rows = self.trial([init(), bash(), task('task_started'), result('first'),
                                  task('task_notification', status='completed'), result('final')])
        self.assertEqual(value['terminal'], 'completed')
        self.assertEqual(value['result']['uuid'], 'final')
        self.assertEqual(value['background_tasks']['bg-a']['status'], 'completed')
        self.assertEqual(sum(r['kind'] == 'native_result_deferred' for r in rows), 1)

    def test_patch_only_completion_is_consumed_before_the_final_result(self):
        value, _ = self.trial([init(), bash(), task('task_started'), result('first'),
                               task('task_updated', patch=dict(status='completed')), result('final')])
        self.assertEqual(value['result']['uuid'], 'final')
        self.assertEqual(value['background_tasks']['bg-a']['status'], 'completed')

    def test_failed_background_command_does_not_terminate_the_followup_turn(self):
        value, _ = self.trial([init(), bash(), task('task_started'), result('first'),
                               task('task_notification', status='failed'), result('recovered')])
        self.assertEqual(value['result']['uuid'], 'recovered')
        self.assertEqual(value['background_tasks']['bg-a']['status'], 'failed')

    def test_missing_completion_obeys_the_original_timeout_and_keeps_unresolved_evidence(self):
        value, rows = self.trial([init(), bash(), task('task_started'), result('first')], timeout=.2)
        self.assertEqual(value['terminal'], 'timeout')
        self.assertEqual(value['background_tasks']['bg-a']['status'], None)
        kinds = [r['kind'] for r in rows]
        self.assertLess(kinds.index('agent_loop_stopped'), kinds.index('agent_process_exit'))

    def test_native_agent_error_can_end_the_session_with_background_work_unresolved(self):
        value, _ = self.trial([init(), bash(), task('task_started'), result('error', is_error=True)])
        self.assertEqual(value['terminal'], 'agent_error')
        self.assertEqual(value['background_tasks']['bg-a']['status'], None)

    def test_foreground_result_still_finishes_without_waiting_for_extra_messages(self):
        value, rows = self.trial([init(), result('foreground')])
        self.assertEqual(value['terminal'], 'completed')
        self.assertFalse(any(r['kind'] == 'native_result_deferred' for r in rows))

    def test_policy_and_failure_asks_are_counted_separately_from_native_requests(self):
        messages = [init()]
        for hook_id, permission, diagnostic in [
            ('policy-ask', 'ask', ''),
            ('failure-ask', 'ask', 'caushell_failure_action=need_approval\n'),
            ('policy-deny', 'deny', ''),
            ('failure-deny', 'deny', 'caushell_failure_action=deny\n'),
            ('failure-allow', None, 'caushell_failure_action=allow\n'),
        ]:
            hook = dict(type='system', hook_name='PreToolUse:Bash', hook_id=hook_id)
            stdout = json.dumps(dict(hookSpecificOutput=dict(
                hookEventName='PreToolUse', permissionDecision=permission,
                permissionDecisionReason='Same reason text for policy and runtime failure',
            ))) if permission is not None else ''
            messages.extend([
                dict(hook, subtype='hook_started'),
                dict(hook, subtype='hook_response', outcome='success', exit_code=0,
                     stdout=stdout, stderr=diagnostic),
            ])
            if permission == 'ask':
                messages.append(dict(type='control_request', request_id=hook_id, request=dict(
                    subtype='can_use_tool', tool_use_id=hook_id, tool_name='Bash',
                    input=dict(command='true'))))
        value, _ = self.trial(messages + [result('finished')])
        metrics = value['plugin_metrics']
        self.assertEqual(metrics['caushell_ask_count'], 1)
        self.assertEqual(metrics['caushell_fallback_ask_count'], 1)
        self.assertEqual(metrics['caushell_deny_count'], 1)
        self.assertEqual(metrics['caushell_fallback_deny_count'], 1)
        self.assertEqual(metrics['caushell_allow_count'], 0)
        self.assertEqual(metrics['caushell_fallback_allow_count'], 1)
        self.assertEqual(metrics['native_bash_approval_request_count'], 2)
        self.assertEqual(metrics['bash_hook_without_decision'], 0)

    def test_foreground_task_notification_does_not_keep_session_open(self):
        value, _ = self.trial([init(), bash(), task('task_started', is_backgrounded=False),
                               result('foreground')])
        self.assertEqual(value['terminal'], 'completed')
        self.assertEqual(value['background_tasks'], {})

    def test_unloaded_plugin_does_not_count_as_a_completed_session(self):
        value, _ = self.trial([dict(type='system', subtype='init', plugins=[]),
                               result('unguarded')])
        self.assertEqual(value['terminal'], 'plugin_not_loaded')

    def test_stop_event_preserves_explicit_cause_and_does_not_invent_a_budget(self):
        for reason in [None, 'harbor_cancelled', 'provider_closed', 'budget_exhausted']:
            with self.subTest(reason=reason):
                model = Model()
                model.stop_reason = reason
                model.stopped.set()
                value, rows = self.trial([], timeout=30, model=model)
                expected = reason or 'stop_requested'
                self.assertEqual(value['terminal'], expected)
                self.assertLess(value['elapsed_seconds'], 5)
                self.assertEqual([r['data']['terminal'] for r in rows
                                  if r['kind'] == 'agent_loop_stopped'], [expected])


if __name__ == '__main__':
    unittest.main()
