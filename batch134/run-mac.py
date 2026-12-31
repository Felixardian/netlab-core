#!/usr/bin/python3 -I
"""Batch 134 macOS launcher. Default is offline. Never pass secrets on argv."""
import hashlib
import os
from pathlib import Path
import re
import resource
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
STAGE = runpy.run_path(str(ROOT / 'src/stage.py'))
APPROVAL = 'REGISTER_PAIR_EXIT_AND_MAP'
KEYS = ('TS_AUTH_KEY_A', 'TS_AUTH_KEY_B')
PARAMS = ('TS134_GATEWAY', 'TS134_EXIT_ID', 'TS134_PROBE_HOST',
          'TS134_PROBE_IPV4', 'TS134_EXPECT_IPV4')
OFFLINE = set('parse_a parse_b capability_a capability_b complete'.split())
ONLINE = OFFLINE | set(('gateway register_a register_b peers tcp_ab tcp_ba udp_ab udp_ba '
                        'dns_ab dns_ba exit_route exit_https lease_a lease_b distinct renew_a renew_b '
                        'workers delete_a delete_b close close_a close_b expire_a expire_b').split())
BASE_ENV = {'PATH': '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
            'LANG': 'C', 'LC_ALL': 'C', 'RUST_BACKTRACE': '0'}


class Blocked(Exception):
    """Only fixed, non-sensitive reason codes are permitted."""


def require(ok, code):
    if not ok:
        raise Blocked(code)


def authorize(mode, env):
    # Capture before starting any subprocess. Never run Cargo in live mode.
    values = {k: env.pop(k, '') for k in (*KEYS, *PARAMS, 'TS134_APPROVE')}
    if mode != '--live':
        require(not any(values[k] for k in KEYS) and not values['TS134_APPROVE'],
                'offline_requires_clean_environment')
        return {}
    require(values['TS134_APPROVE'] == APPROVAL, 'approval_required')
    require(all(values[k] for k in KEYS), 'two_enrollment_keys_required')
    require(values[KEYS[0]] != values[KEYS[1]], 'independent_keys_required')
    require(all(re.fullmatch(r'tskey-auth-[!-~]{9,501}', values[k]) for k in KEYS),
            'invalid_enrollment_input')
    require(all(0 < len(values[k]) <= 253 and values[k].isascii() and
                not any(c.isspace() for c in values[k]) for k in PARAMS),
            'missing_or_invalid_test_scope')
    return values


def locations():
    local = ROOT.parents[1] / 'work'
    repo = Path(os.environ.get('NETLAB_CORE', local / 'netlab-core')).resolve()
    cache = Path(os.environ.get('TS134_WORK', local / 'b134' if repo == local / 'netlab-core'
                                else repo.parent / '.b134-cache'))
    require(repo.is_dir() and (repo / 'Cargo.lock').is_file(), 'need_batch133_NETLAB_CORE')
    require(not cache.is_symlink(), 'unsafe_work_directory')
    cache = cache.resolve()
    require(repo != cache and repo not in cache.parents and cache not in repo.parents,
            'work_must_be_separate_from_repo')
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = cache.stat()
    require(info.st_uid == os.geteuid() and (info.st_mode & 0o077) == 0,
            'work_must_be_private_0700')
    return repo, cache


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def build(repo, cache, directory, tests):
    dst = directory / 'source'
    STAGE['snapshot'](repo, dst)
    STAGE['instrument'](dst)
    print('source_133 pass', flush=True)
    env = dict(BASE_ENV, HOME=os.environ['HOME'], TMPDIR=str(directory),
               CARGO_NET_OFFLINE='true', CARGO_PROFILE_DEV_DEBUG='0',
               CARGO_PROFILE_TEST_DEBUG='0', CARGO_TARGET_DIR=str(cache / 'target'))
    for k in ('CARGO_HOME', 'RUSTUP_HOME'):
        if os.environ.get(k):
            env[k] = os.environ[k]
    cargo = shutil.which('cargo', path=env['PATH'] + ':' + str(Path.home() / '.cargo/bin'))
    require(cargo, 'cargo_required')
    env['PATH'] = str(Path(cargo).parent) + ':' + env['PATH']

    def call(action, package, args, label):
        print(label + ' begin', flush=True)
        cmd = [cargo, action, '--locked', '--offline', '-p', package] + args
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=env, cwd=dst, timeout=3600)
        # No raw build/test output, file paths, environment or exception messages.
        if result.returncode != 0:
            codes = sorted(set(re.findall(rb'error\[(E\d{4})\]', result.stdout)))
            if codes:
                print('compiler ' + ' '.join(x.decode() for x in codes))
            if b'Operation not permitted' in result.stdout and action == 'test':
                raise Blocked(label + '_loopback_permission_required')
            raise Blocked(label + '_failed')
        if action == 'test':
            m = re.search(rb'test result: ok\. (\d+) passed; 0 failed;', result.stdout)
            require(m and int(m[1]) > 0, 'empty_test_selection')
            print(label + ' pass ' + m[1].decode(), flush=True)
        else:
            print(label + ' pass', flush=True)

    example = ['--example', 'tailscale_134']
    call('build', 'sing-box-box', example, 'build')
    if tests:
        call('test', 'sing-box-box', example, 'probe_tests')
        call('test', 'sing-box-tailscale-node', ['--lib', '--', '--test-threads=1'], 'node_tests')
        call('test', 'sing-box-endpoint', ['--lib', 'tailscale', '--', '--test-threads=1'], 'endpoint_tests')
    return cache / 'target/debug/examples/tailscale_134'


def classify(msg, live):
    if len(msg) > 64 or not msg.endswith(b'\n'):
        return None
    if not msg.isascii():
        return None
    parts = msg[:-1].decode('ascii').split(' ')
    if len(parts) != 2:
        return None
    key, value = parts
    if key in (ONLINE if live else OFFLINE) | {'interrupted'} and value in ('pass', 'fail'):
        return key, value
    if live:
        if key == 'run' and re.fullmatch('[0-9a-f]{16}', value):
            return key, value
        if key in ('protocol_a', 'protocol_b') and value in ('pcp', 'pmp', 'upnp', 'none'):
            return key, value
        if key == 'enrollment' and value == 'begin':
            return key, value
    return None


def passed(events, live):
    needed = ONLINE if live else OFFLINE
    if any(events.get(k) != 'pass' for k in needed) or 'interrupted' in events:
        return False
    return not live or ('run' in events and events.get('enrollment') == 'begin' and
                        all(events.get(k) in ('pcp', 'pmp', 'upnp')
                            for k in ('protocol_a', 'protocol_b')))


def probe(binary, secrets, directory):
    live = bool(secrets)
    mode = '--live' if live else '--check'
    home = directory / 'empty'
    home.mkdir(mode=0o700)
    read_fd, write_fd = os.pipe()
    env = dict(BASE_ENV, HOME=str(home), TMPDIR=str(home), TS134_RESULT_FD=str(write_fd),
               SING_BOX_TAILSCALE_BACKEND='rust', **secrets)
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    saved = {}
    child = None
    pending = []

    def forward(sig, _frame):
        if child is None:
            pending.append(sig)
        elif child.poll() is None:
            child.send_signal(sig)

    if live:
        for sig in signals:
            saved[sig] = signal.signal(sig, forward)
    try:
        with os.fdopen(read_fd, 'rb', buffering=0) as reader:
            try:
                child = subprocess.Popen([str(binary), mode], cwd=home, env=env,
                                         pass_fds=(write_fd,), start_new_session=True,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            finally:
                os.close(write_fd)
                env.clear()
                secrets.clear()
            for sig in pending:
                forward(sig, None)
            events = {}
            bad = False
            import select
            import time
            deadline = time.monotonic() + (790 if live else 30)
            buf = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    child.terminate()
                    bad = True
                    break
                if not select.select([reader], [], [], min(remaining, 1))[0]:
                    continue
                chunk = reader.read(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                while b'\n' in buf:
                    line, _, tail = buf.partition(b'\n')
                    buf = bytearray(tail)
                    pair = classify(bytes(line) + b'\n', live)
                    if not pair or pair[0] in events:
                        bad = True
                        continue
                    events[pair[0]] = pair[1]
                    try:
                        print(*pair, flush=True)
                    except (OSError, BrokenPipeError):
                        # Keep supervising cleanup when the terminal disappears.
                        pass
                if len(buf) > 256:
                    bad = True
                    buf.clear()
            try:
                code = child.wait(timeout=65 if live else 10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise Blocked('worker_timeout_manual_review')
            require(not any(home.iterdir()), 'unexpected_runtime_file')
            require(not bad and not buf and code == 0 and passed(events, live), 'incomplete_or_failed')
    finally:
        for sig, old in saved.items():
            signal.signal(sig, old)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    args = sys.argv[1:] or ['--check']
    require(len(args) == 1 and args[0] in ('--check','--test','--live'), 'use_check_test_or_live')
    mode = args[0]
    secrets = authorize(mode, os.environ)
    require(sys.platform == 'darwin', 'macOS_required')
    repo, cache = locations()
    import fcntl
    lock = os.open(cache / 'exclusive.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise Blocked('another_run_is_active')
    fingerprint = STAGE['fingerprint']()
    ready = cache / 'checked'
    binary = cache / 'probe'
    with tempfile.TemporaryDirectory(dir=cache, prefix='scratch-') as folder:
        temp = Path(folder)
        inspected = (mode != '--test' and binary.is_file() and not binary.is_symlink()
                     and ready.is_file() and not ready.is_symlink()
                     and stat.S_IMODE(binary.stat().st_mode) == 0o700
                     and ready.read_text() == fingerprint + ' ' + digest(binary))
        if mode == '--live':
            require(inspected, 'run_offline_check_first')
            print('live_scope two_ephemeral_nodes_and_gateway', flush=True)
            probe(binary, secrets, temp)
            print('live_verified check_admin_and_gateway', flush=True)
        elif inspected:
            STAGE['snapshot'](repo)
            print('source_133 pass')
            print('checked_binary pass')
            probe(binary, {}, temp)
            print('offline_ready no_live_connection')
        else:
            built = build(repo, cache, temp, mode == '--test')
            require(fingerprint == STAGE['fingerprint'](), 'inputs_changed_during_build')
            shutil.copyfile(built, temp / 'candidate')
            (temp / 'candidate').chmod(0o700)
            probe(temp / 'candidate', {}, temp)
            (temp / 'receipt').write_text(fingerprint + ' ' + digest(temp / 'candidate'))
            (temp / 'candidate').replace(binary)
            (temp / 'receipt').replace(ready)
            print('offline_ready no_live_connection')
    os.close(lock)


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        print('blocked', str(error) if isinstance(error, Blocked) else
              'source_or_manifest_mismatch' if isinstance(error, ValueError) else 'local_execution_failed')
        if '--live' in sys.argv:
            print('verify_both_devices_and_gateway_before_retry')
        sys.exit(2 if isinstance(error, Blocked) and str(error) != 'incomplete_or_failed' else 1)
