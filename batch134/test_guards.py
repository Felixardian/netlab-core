#!/usr/bin/python3 -I
"""No network, no device construction, no late-bound arguments from the shell."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
m = runpy.run_path(str(HERE / 'run-mac.py'))
authorize, passed, classify = (m[k] for k in ('authorize', 'passed', 'classify'))
Blocked = m['Blocked']


class Offline(unittest.TestCase):
    def test_no_approval_no_live_work(self):
        for env in ({}, {'TS134_APPROVE': '1'}, {'TS134_APPROVE': m['APPROVAL']}):
            with self.assertRaises(Blocked):
                authorize('--live', env)

    def test_missing_same_and_malformed(self):
        for a, b in (('', 'x'), ('x', ''), ('x', 'x'), ('x', 'y')):
            with self.assertRaises(Blocked):
                authorize('--live', dict(TS134_APPROVE=m['APPROVAL'],
                                         TS_AUTH_KEY_A=a, TS_AUTH_KEY_B=b))

    def test_offline_never_accepts_credential_environment(self):
        for mode in ('--check', '--test'):
            for k in m['KEYS'] + ('TS134_APPROVE',):
                with self.assertRaises(Blocked):
                    authorize(mode, {k: 'not-a-credential'})

    def test_complete_scope_only_in_memory(self):
        # A shape-only synthetic value generated at runtime, never handed to a probe.
        env = {key: 'tskey-' + 'auth-' + secrets.token_hex(14) for key in m['KEYS']}
        env.update(TS134_APPROVE=m['APPROVAL'])
        for key in m['PARAMS']:
            with self.assertRaises(Blocked):
                authorize('--live', env.copy())
            env[key] = 'example'
        env['UNRELATED'] = 'stripped'
        values = authorize('--live', env)
        self.assertEqual(set(env), {'UNRELATED'})
        self.assertNotIn('UNRELATED', values)
        values.clear()

    def test_no_arbitrary_output(self):
        for raw in (b'gate pass\n', b'complete  pass\n', b'complete pass\r\n',
                    b'run arbitrary\n', b'run ' + b'a' * 65 + b'\n', b'secret\n',
                    b'protocol_b upnp\x80\n', b'complete fail\ncomplete pass\n'):
            self.assertIsNone(classify(raw, True))
        self.assertIsNone(classify(b'register_a pass\n', False))
        self.assertEqual(classify(b'dns_ba pass\n', True), ('dns_ba', 'pass'))

    def test_no_partial_or_skipped_success(self):
        status = {k: 'pass' for k in m['ONLINE']}
        status.update(run='0123456789abcdef', enrollment='begin',
                      protocol_a='pcp', protocol_b='pmp')
        self.assertTrue(passed(status, True))
        for key in status:
            partial = dict(status)
            del partial[key]
            self.assertFalse(passed(partial, True))
        for key in m['ONLINE']:
            self.assertFalse(passed(dict(status, **{key: 'fail'}), True))
        self.assertFalse(passed(dict(status, interrupted='fail'), True))
        self.assertFalse(passed(dict(status, protocol_b='none'), True))

    def test_configs_and_pins(self):
        stage = m['STAGE']
        stage['fingerprint']()
        endpoints = []
        for name in ('a', 'b'):
            data = json.loads((HERE / 'configs' / (name + '.json')).read_bytes())
            self.assertEqual(len(data['endpoints']), 1)
            self.assertNotIn('auth_key', json.dumps(data))
            ep = data['endpoints'][0]
            self.assertTrue(ep['ephemeral'])
            self.assertEqual(ep['type'], 'tailscale')
            self.assertFalse(ep['accept_routes'])
            self.assertFalse(data['dns']['servers'][1]['accept_default_resolvers'])
            self.assertEqual(data['dns']['servers'][1]['endpoint'], ep['tag'])
            self.assertNotIn('inbounds', data)
            endpoints.append(ep)
        for k in ('hostname', 'state_directory', 'listen_port', 'tag'):
            self.assertNotEqual(endpoints[0][k], endpoints[1][k])
        self.assertNotIn('exit_node', endpoints[1])

    def test_launcher_rejects_before_build_and_hides_inputs(self):
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch) / 'no-build'
            marker = secrets.token_hex(20)
            for args, extras in [(['--live'], {}), (['--live'], {'TS134_APPROVE':m['APPROVAL']}),
                                 ([], {'TS_AUTH_KEY_A':marker}), (['--check', marker],{})]:
                env = dict(PATH='/usr/bin:/bin', TS134_WORK=str(work), **extras)
                r = subprocess.run([str(HERE / 'run-mac.py'), *args], env=env, cwd=scratch,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8)
                self.assertEqual(r.returncode, 2)
                self.assertNotIn(marker.encode(), r.stdout)
                self.assertFalse(work.exists())

    def test_credential_transport_without_endpoint(self):
        # A local dummy child proves argv/environment/FD separation, with no SDK linked.
        with tempfile.TemporaryDirectory() as scratch:
            temp = Path(scratch)
            mock = temp / 'mock'
            mock.write_text("#!" + sys.executable + """ -I
import os,sys
assert sys.argv[1:]==['--live']
assert os.environ['TS_AUTH_KEY_A'] != os.environ['TS_AUTH_KEY_B']
assert not os.environ.get('UNRELATED_TEST_ENV')
print(os.environ['TS_AUTH_KEY_A'], file=sys.stderr)
os.write(int(os.environ['TS134_RESULT_FD']), b'parse_a pass\\nunexpected output\\n')
""")
            mock.chmod(stat.S_IRWXU)
            fake = {k:secrets.token_hex(20) for k in m['KEYS']}
            original = list(fake.values())
            capture = io.StringIO()
            os.environ['UNRELATED_TEST_ENV'] = 'not-forwarded'
            try:
                with self.assertRaises(Blocked), contextlib.redirect_stdout(capture):
                    m['probe'](mock, fake, temp)
            finally:
                del os.environ['UNRELATED_TEST_ENV']
            self.assertEqual(capture.getvalue(), "parse_a pass\n")
            self.assertFalse(fake)
            self.assertFalse(any(x in capture.getvalue() for x in original))
            self.assertEqual(list((temp / 'empty').iterdir()), [])

    def test_modified_template_refused_before_use(self):
        stage = m['STAGE']
        with tempfile.TemporaryDirectory() as scratch:
            kit = Path(scratch)
            (kit/'configs').mkdir()
            (kit/'configs/a.json').write_bytes((HERE/'configs/a.json').read_bytes() + b' ')
            target = stage['fingerprint'].__globals__
            old = target['ROOT']
            try:
                target['ROOT'] = kit
                with self.assertRaises(ValueError):
                    stage['fingerprint']()
            finally:
                target['ROOT'] = old

    def test_unknown_or_changed_binary_never_gets_secrets(self):
        # Test the receipt check through the CLI with a placeholder, no executable probe.
        with tempfile.TemporaryDirectory() as scratch:
            work = Path(scratch)
            repo = work/'repo'
            repo.mkdir()
            (repo/'Cargo.lock').touch()
            cache = work/'private'
            cache.mkdir(mode=0o700)
            (cache/'probe').write_bytes(b'not an executable')
            (cache/'probe').chmod(0o700)
            (cache/'checked').write_text('untrusted')
            # Pass mock strings only to the gate, never invoke a network client.
            values = {k:'tskey-'+'auth-'+secrets.token_hex(16) for k in m['KEYS']}
            values.update({k:'example' for k in m['PARAMS']})
            env = dict(PATH='/usr/bin:/bin', NETLAB_CORE=str(repo), TS134_WORK=str(cache),
                       TS134_APPROVE=m['APPROVAL'], **values)
            result=subprocess.run([str(HERE/'run-mac.py'), '--live'], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=12)
            self.assertEqual(result.returncode,2)
            self.assertIn(b'run_offline_check_first',result.stdout)
            self.assertFalse(any(values[k].encode() in result.stdout for k in m['KEYS']))
            self.assertEqual({p.name for p in cache.iterdir()}, {'probe','checked','exclusive.lock'})

    def test_source_change_refused(self):
        with tempfile.TemporaryDirectory() as scratch:
            tree = Path(scratch)
            for d in ('crates','experiments','tools','vendor'):
                (tree / d).mkdir()
            with self.assertRaises(ValueError):
                m['STAGE']['snapshot'](tree, tree/'stage')
            self.assertFalse((tree / 'stage').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
