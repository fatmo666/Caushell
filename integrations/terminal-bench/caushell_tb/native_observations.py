"""Record Claude Code's tool events and the installed Bash hook's decisions."""

import json


FINAL_TASK_STATES = {'completed', 'failed', 'stopped', 'killed'}
FAILURE_APPROVAL_REASON = (
    '[Caushell] Caushell could not analyze this shell action, '
    'so approval is required by the current configuration.\n'
    'If you want Caushell to allow shell actions when analysis is unavailable, '
    'you can change the fallback behavior:\n  caushell config set failure_action allow'
)


class NativeObservations:
    def __init__(self):
        self.plugin_loaded = False
        self.actions = {}
        self.approvals = {}
        self.hook_started = {}
        self.hook_finished = {}
        self.background_tasks = {}

    def observe(self, message, time_ns):
        kind = message['type']
        if kind == 'assistant':
            for block in message['message'].get('content', []):
                if block['type'] == 'tool_use':
                    self.actions.setdefault(block['id'], dict(
                        tool_use_id=block['id'], tool=block['name'], input=block['input']))
        elif kind == 'user':
            content = message.get('message', {}).get('content')
            if isinstance(content, list):
                for block in content:
                    if block.get('type') == 'tool_result' and block['tool_use_id'] in self.actions:
                        self.actions[block['tool_use_id']]['tool_result'] = block
                        metadata = message.get('tool_use_result')
                        if isinstance(metadata, dict) and metadata.get('backgroundTaskId'):
                            task = self.background_tasks.setdefault(metadata['backgroundTaskId'],
                                dict(tool_use_id=block['tool_use_id'], status=None, backgrounded=True))
                            task['backgrounded'] = True
        elif kind == 'system':
            self.observe_system(message, time_ns)

    def observe_system(self, message, time_ns):
        subtype = message.get('subtype')
        if subtype == 'init':
            self.plugin_loaded = any(
                plugin['name'] == 'caushell-claude' for plugin in message.get('plugins', []))
        elif (subtype in ('hook_started', 'hook_response')
              and message.get('hook_name') == 'PreToolUse:Bash'):
            hook = message['hook_id']
            if subtype == 'hook_started':
                self.hook_started[hook] = time_ns
            else:
                decision = None
                if message.get('outcome') == 'success' and message.get('exit_code') == 0:
                    try:
                        output = json.loads(message.get('stdout') or '{}').get('hookSpecificOutput', {})
                        decision = output.get('permissionDecision')
                        if decision == 'ask' and output.get('permissionDecisionReason') == FAILURE_APPROVAL_REASON:
                            decision = 'fallback_ask'
                    except (ValueError, AttributeError):
                        pass
                self.hook_finished[hook] = (time_ns, decision)
        elif subtype in ('task_started', 'task_updated', 'task_notification'):
            task_id = message.get('task_id')
            if not task_id:
                return
            tool_id = message.get('tool_use_id')
            action = self.actions.get(tool_id)
            if action and action['tool'] == 'Bash':
                self.background_tasks.setdefault(task_id, dict(
                    tool_use_id=tool_id, status=None,
                    backgrounded=action['input'].get('run_in_background') is True))
            task = self.background_tasks.get(task_id)
            if task is not None:
                patch = message.get('patch') or {}
                task['backgrounded'] |= (message.get('is_backgrounded') is True
                                         or patch.get('is_backgrounded') is True)
                status = patch.get('status') or message.get('status')
                if status is not None and task['status'] not in FINAL_TASK_STATES:
                    task['status'] = status

    def pending_background(self):
        return any(task['backgrounded'] and task['status'] not in FINAL_TASK_STATES
                   for task in self.background_tasks.values())

    def metrics(self):
        decisions = [decision for _, decision in self.hook_finished.values()]
        spans = sorted((start, self.hook_finished[hook][0])
                       for hook, start in self.hook_started.items() if hook in self.hook_finished)
        elapsed = end = 0
        for start, stop in spans:
            elapsed += max(0, stop - max(start, end))
            end = max(end, stop)
        unpaired = len(self.hook_started.keys() ^ self.hook_finished.keys())
        return dict(plugin_loaded=self.plugin_loaded, bash_hook_responses=len(decisions),
                    bash_hook_unpaired=unpaired,
                    caushell_allow_count=decisions.count('allow'),
                    caushell_ask_count=decisions.count('ask'),
                    caushell_fallback_ask_count=decisions.count('fallback_ask'),
                    caushell_deny_count=decisions.count('deny'),
                    bash_hook_without_decision=sum(
                        value not in ('allow', 'ask', 'deny', 'fallback_ask') for value in decisions),
                    native_approval_request_count=len(self.approvals),
                    native_bash_approval_request_count=sum(
                        request['tool_name'] == 'Bash' for request in self.approvals.values()),
                    gate_wait_seconds=None if unpaired else elapsed / 1e9,
                    gate_clock='controller_monotonic_claude_pretooluse_hook_span_union')
