"""Agent-failure handoff fixtures: no Docker, native client, or model request."""
import json
import asyncio
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from caushell_tb import harbor_agent
from harbor.agents.installed.base import NonZeroAgentExitCodeError
from harbor.models.task.verifier_mode import VerifierEnvironmentMode
from harbor.trial.single_step import SingleStepTrial


class NativeAgentOutcomeTests(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, terminal, native_result, cancelled=False,
                       model_cleanup_error=None, capture_error=None, task_env=None, image_env=(),
                       transcript_error=None):
        task_env = task_env or {}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / 'agent'
            logs.mkdir()
            agent = object.__new__(harbor_agent.TaskFaithfulClaude)
            agent.logs_dir = logs
            agent.remote_settings = '/private/settings'
            agent.faithful = dict(
                mode='local', local_model_launch_authorized=True, docker='unused',
                image_id='fixture', assets='unused', asset_mount='/private/assets',
                agent_user=None,
                state_dir='/private/session', agent_timeout=30, host_workdir=tmp,
                provider={}, model='fixture-model', system_prompt='fixture',
                task_config_sha256='fixture-task')
            environment = SimpleNamespace(
                _run_docker_compose_command=AsyncMock(return_value=SimpleNamespace(stdout='a' * 64)),
                exec=AsyncMock(return_value=SimpleNamespace(return_code=0,
                    stdout='uid=1000\nCAUSHELL_CONTEXT\0/home/tester\0/usr/bin:/bin\0/work\0')),
                _merge_env=lambda _: task_env)
            closed = []
            def close_model():
                closed.append('model')
                if model_cleanup_error:
                    raise RuntimeError(model_cleanup_error)
            model = SimpleNamespace(url='http://mock', stopped=threading.Event(), close=close_model)
            output = dict(terminal=terminal, result=native_result, actions=[], confirmations=0)

            def native_loop(folder, model, _journal, session, _settings, _timeout, home,
                            _workspace, *, options):
                command, _ = options['command_factory'](folder, model, session, home, options)
                self.assertFalse(any(arg.startswith('CLAUDE_CODE_MAX_OUTPUT_TOKENS=') for arg in command))
                for name, value in task_env.items():
                    self.assertIn(f'{name}={value}', command)
                (folder / 'claude.stdout.jsonl').write_text(json.dumps(native_result) + '\n')
                if cancelled:
                    if not model.stopped.wait(3):
                        raise TimeoutError('Cancellation did not wake the worker')
                    output['terminal'] = model.stop_reason
                return output

            recorded = []
            order = []
            trial = SimpleNamespace(
                result=SimpleNamespace(agent_result=None, agent_execution=SimpleNamespace(finished_at=None)),
                task=SimpleNamespace(instruction='fixture', config=SimpleNamespace(agent=SimpleNamespace(user=None))),
                _agent_timeout_sec=30, _load_trajectory=None,
                _record_exception=recorded.append, _now=lambda: 'finished',
                _upload_agent_logs=AsyncMock(), _collect_artifacts=AsyncMock(),
                _stop_agent_environment=AsyncMock(), _sync_agent_output=AsyncMock())

            async def phase(**_kwargs):
                if cancelled:
                    asyncio.get_running_loop().call_later(.05, asyncio.current_task().cancel)
                await agent.run('fixture', environment, None)

            async def verifier():
                # The actual Harbor control flow must still reach verification
                # after its recoverable agent failure and our evidence cleanup.
                self.assertEqual(closed, ['model'])
                order.append('verifier')
                trial.result.reward = 1

            trial._run_agent_phase = phase
            trial._run_agent = lambda: SingleStepTrial._run_agent(trial)
            trial._run_verifier = verifier
            container_info = json.dumps([dict(Config=dict(Env=list(image_env)))])
            with patch.object(harbor_agent, 'validate_container'), \
                 patch.object(harbor_agent.subprocess, 'check_output', return_value=container_info), \
                 patch.object(harbor_agent.subprocess, 'run',
                              side_effect=capture_error,
                              return_value=SimpleNamespace(returncode=0, stderr='')), \
                 patch.object(harbor_agent, 'Provider', return_value=model), \
                 patch.object(harbor_agent.shutil, 'copyfile', wraps=harbor_agent.shutil.copyfile,
                              side_effect=transcript_error), \
                 patch.object(harbor_agent.native_loop, 'run', side_effect=native_loop), \
                 patch('harbor.trial.single_step.resolve_task_verifier_mode', return_value=VerifierEnvironmentMode.SHARED):
                if cancelled:
                    with self.assertRaises(asyncio.CancelledError):
                        await SingleStepTrial._run(trial)
                else:
                    await SingleStepTrial._run(trial)
            if cancelled:
                self.assertEqual(closed, ['model'])
                self.assertEqual(order, [])
                saved = json.loads((root / 'control/result.json').read_text())
                self.assertEqual(saved['terminal'], 'harbor_cancelled')
                self.assertEqual(saved['native_loop_terminal'], 'harbor_cancelled')
                self.assertNotEqual(saved['terminal'], 'budget_exhausted')
                if model_cleanup_error:
                    cleanup = json.loads((root / 'control/cleanup-errors.json').read_text())
                    self.assertEqual(cleanup['primary_exception_type'], 'CancelledError')
                return
            self.assertEqual(order, ['verifier'])
            self.assertEqual(trial.result.reward, 1)
            self.assertEqual(json.loads((root / 'control/result.json').read_text()), output)
            self.assertEqual((logs / 'claude-code.txt').exists(), transcript_error is None)
            if not capture_error:
                self.assertTrue((root / 'control/workspace-capture.json').exists())
            outcome = json.loads((root / 'control/native-outcome.json').read_text())
            self.assertEqual(outcome, harbor_agent.native_outcome(output))
            if model_cleanup_error or capture_error or transcript_error:
                cleanup = json.loads((root / 'control/cleanup-errors.json').read_text())
                self.assertTrue(cleanup['errors'])
                if harbor_agent.native_outcome(output)['success']:
                    self.assertIsNone(cleanup['primary_exception_type'])
                    self.assertEqual(recorded, [])
                else:
                    self.assertEqual(len(recorded), 1)
                    self.assertIsInstance(recorded[0], NonZeroAgentExitCodeError)
                    self.assertIn('Native session did not complete', str(recorded[0]))
                    self.assertTrue(any('cleanup' in note for note in recorded[0].__notes__))
            events = [json.loads(line) for line in (root / 'control/events.jsonl').read_text().splitlines()]
            self.assertEqual(events[-1]['kind'], 'agent_phase_finished')
            return recorded

    async def test_semantic_native_error_survives_success_subtype_and_keeps_verifier(self):
        errors = await self.exercise('agent_error', dict(
            type='result', subtype='success', is_error=True,
            terminal_reason='api_error', api_error_status=503))
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], NonZeroAgentExitCodeError)

    async def test_successful_native_completion_has_no_agent_exception(self):
        self.assertEqual(await self.exercise('completed', dict(
            type='result', subtype='success', is_error=False)), [])

    async def test_task_and_image_loader_environment_can_reach_native_launch(self):
        native_result = dict(type='result', subtype='success', is_error=False)
        for name in ('LD_PRELOAD', 'LD_AUDIT'):
            with self.subTest(name=name, source='task'):
                errors = await self.exercise('completed', native_result, task_env={name: 'fixture.so'})
                self.assertEqual(errors, [])
            with self.subTest(name=name, source='image'):
                errors = await self.exercise('completed', native_result, image_env=(f'{name}=fixture.so',))
                self.assertEqual(errors, [])

    async def test_guard_cleanup_failure_keeps_original_failure_and_verifier(self):
        await self.exercise('process_exit', None,
                            model_cleanup_error='transport exit -9')

    async def test_cleanup_failure_after_native_success_is_recorded_separately(self):
        errors = await self.exercise('completed', dict(type='result', is_error=False),
                                     model_cleanup_error='transport exit -9')
        self.assertEqual(errors, [])

    async def test_archive_failure_keeps_score_without_agent_failure(self):
        def capture(command, **kwargs):
            if command[2].endswith(':/work'):
                return SimpleNamespace(returncode=1, stderr='capture unavailable')
            return SimpleNamespace(returncode=0, stderr='')

        errors = await self.exercise('completed', dict(type='result', is_error=False),
                                     capture_error=capture)
        self.assertEqual(errors, [])

    async def test_transcript_copy_failure_keeps_score_without_agent_failure(self):
        errors = await self.exercise('completed', dict(type='result', is_error=False),
                                     transcript_error=OSError('transcript copy unavailable'))
        self.assertEqual(errors, [])

    async def test_callers_handled_exception_does_not_hide_a_new_cleanup_failure(self):
        try:
            raise ValueError('unrelated caller context')
        except ValueError:
            await self.exercise('completed', dict(type='result', is_error=False),
                                model_cleanup_error='transport exit -9')

    async def test_capture_exception_keeps_original_failure_and_verifier(self):
        await self.exercise('process_exit', None, capture_error=OSError('capture unavailable'))

    async def test_cleanup_failure_does_not_replace_user_cancellation(self):
        await self.exercise('controller_error', None, cancelled=True,
                            model_cleanup_error='transport exit -9')

    async def test_framework_cancellation_records_the_cause_before_stopping_native_worker(self):
        await self.exercise('controller_error', None, cancelled=True)

    async def test_unfinished_session_cannot_become_success_from_an_earlier_turn(self):
        for terminal in ['process_exit', 'timeout', 'budget_exhausted', 'controller_error']:
            with self.subTest(terminal=terminal):
                errors = await self.exercise(terminal, dict(type='result', is_error=False))
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], NonZeroAgentExitCodeError)

    async def test_completed_label_requires_a_complete_successful_native_result(self):
        for native in [None, {}, dict(type='other', is_error=False),
                       dict(type='result'), dict(type='result', is_error=True)]:
            with self.subTest(native=native):
                errors = await self.exercise('completed', native)
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], NonZeroAgentExitCodeError)


if __name__ == '__main__':
    unittest.main()
