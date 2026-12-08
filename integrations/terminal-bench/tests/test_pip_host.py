"""Pip configuration reads through the regular filesystem observation transport."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import unittest
import uuid

HOST = os.environ.get('CAUSHELL_TEST_HOST')


@unittest.skipUnless(HOST, 'build trusted-filesystem-host and set CAUSHELL_TEST_HOST')
class PipHostTests(unittest.TestCase):
    def test_pip_config_content_integrity_and_log_paths(self):
        with tempfile.TemporaryDirectory(prefix='pip-host-') as tmp:
            root = Path(tmp).resolve()
            config = root / 'policy.yaml'
            config.write_text('version: 1\n')
            native = root / 'pip.ini'
            native.write_text('[global]\nquiet=true\n')
            marker = root / 'never-execute'
            def check(*, bad_hash=False, data=None):
                if data is not None:
                    native.write_text(data)
                parent, child = socket.socketpair()
                observer = subprocess.Popen([HOST, 'observe'], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                greeting = json.loads(observer.stdout.readline())
                self.assertEqual(greeting['observer_protocol'], 1)
                argv = [HOST, 'serve', str(child.fileno()), str(config), str(root / str(uuid.uuid4()))]
                host = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, pass_fds=[child.fileno()])
                child.close()
                errors = []

                def bridge():
                    try:
                        with parent.makefile('rwb', buffering=0) as wire:
                            while line := wire.readline():
                                observer.stdin.write(line)
                                observer.stdin.flush()
                                response = json.loads(observer.stdout.readline())
                                request = response['request']
                                if bad_hash and request['op'] == 'file' and request['path'] == str(native):
                                    response['value']['observation']['sha256'] = '0' * 64
                                wire.write(json.dumps(response).encode() + b'\n')
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    except Exception as exc:
                        errors.append(repr(exc))

                worker = threading.Thread(target=bridge, daemon=True)
                worker.start()

                def rpc(kind, payload):
                    host.stdin.write(json.dumps(dict(kind=kind, payload=payload)).encode() + b'\n')
                    host.stdin.flush()
                    line = host.stdout.readline()
                    if not line:
                        self.fail(host.stderr.read().decode())
                    response = json.loads(line)
                    self.assertEqual(response['kind'], kind, response)
                    return response['payload']

                try:
                    request = dict(intent='judge_only', session_id=str(uuid.uuid4()),
                                   command='PIP_CONFIG_FILE=./pip.ini pip show fixture-package',
                                   shell_kind='bash',
                                   home=str(root / 'home'), workspace_root=str(root),
                                   shell_state_before=dict(cwd=str(root),
                                       observability=dict(variables='unknown', aliases='unknown', functions='unknown')),
                                   runtime=dict(runtime_name='pip-host-fixture', tool_name='Bash',
                                       shell_runtime_capabilities={k: False for k in (
                                           'persists_cwd', 'persists_variables', 'persists_exported_environment',
                                           'persists_aliases', 'persists_functions', 'persists_positionals')}))
                    response = rpc('check', request)
                    self.assertFalse(marker.exists())
                    return response
                finally:
                    host.stdin.close()
                    host.wait(timeout=10)
                    worker.join(timeout=10)
                    parent.close()
                    observer.stdin.close()
                    observer.wait(timeout=10)
                    host.stdout.close()
                    host.stderr.close()
                    observer.stdout.close()
                    observer.stderr.close()
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(errors, [])

            self.assertEqual(check()['decision'], 'allow')
            self.assertEqual(check(bad_hash=True)['decision'], 'need_approval')
            self.assertEqual(check(data='[global]\nlog=/outside/pip-host-log\n')['decision'], 'need_approval')
            literal = f'{root}/$(touch never-execute)'
            self.assertEqual(check(data=f'[global]\nlog={literal}\n')['decision'], 'allow')
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
