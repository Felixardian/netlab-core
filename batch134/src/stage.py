"""Build-only instrumentation of an authenticated, disposable batch 133 copy."""
from hashlib import sha256
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
BASE = 'd35840053e9f11414aa54b4a67436c4444c70400c7e726b6e92d5fffdc01820d'
CONFIGS = {'a': '9dc3fd1944ac2c6ff01b6c5a619873271d1f3f30e2f07016c8ca0b91213ce689',
           'b': '7a9028fd1241ead38b97ab00fce76d0664dc8939ea12a1ba3e9808a6c5814d62'}


def check(condition):
    if not condition:
        raise ValueError('input mismatch')


def fingerprint():
    digest = sha256()
    for name, wanted in CONFIGS.items():
        data = (ROOT / 'configs' / (name + '.json')).read_bytes()
        check(sha256(data).hexdigest() == wanted)
        digest.update(data)
    for path in ['run-mac.py', 'src/stage.py', 'src/lab.rs', 'src/main.rs']:
        digest.update(sha256((ROOT / path).read_bytes()).digest())
    return digest.hexdigest()


def snapshot(repo, dst=None):
    # Pin all build inputs before editing by line number. Never copy local state.
    files = [Path('Cargo.lock'), Path('Cargo.toml')]
    for subdir in ('crates', 'experiments', 'tools', 'vendor'):
        folder = repo / subdir
        check(folder.is_dir() and not folder.is_symlink())
        for src in folder.rglob('*'):
            check(not src.is_symlink())
            if src.is_file() and src.name != '.DS_Store' and 'target' not in src.relative_to(repo).parts:
                files.append(src.relative_to(repo))
    check(len(files) == 1035)
    h = sha256()
    for rel in sorted(files):
        src = repo / rel
        check(not src.is_symlink() and src.is_file())
        data = src.read_bytes()
        h.update(rel.as_posix().encode() + b'\0' + sha256(data).digest())
    check(h.hexdigest() == BASE)
    if dst is None:
        return
    dst.mkdir(mode=0o700)
    copy_hash = sha256()
    for rel in sorted(files):
        data = (repo / rel).read_bytes()
        copy_hash.update(rel.as_posix().encode() + b'\0' + sha256(data).digest())
        target = dst / rel
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(data)
    check(copy_hash.hexdigest() == BASE)


def instrument(dst):
    node = dst / 'crates/endpoint/tailscale-node'
    ep = dst / 'crates/endpoint/src/tailscale'
    box = dst / 'crates/box'

    def edit(path, changes):
        # Anchor-based: each key must match exactly one line.
        lines = path.read_text().splitlines(keepends=True)
        for anchor, transform in changes.items():
            hits = [i for i, line in enumerate(lines) if anchor in line]
            check(len(hits) == 1)
            lines[hits[0]] = transform(lines[hits[0]])
        path.write_text(''.join(lines))

    def before(s):
        return lambda line: s + '\n' + line

    def after(s):
        return lambda line: line + s + '\n'

    def public(line):
        return '    pub ' + line[line.index('async fn'):]

    # Reuse the checkout's explicit control-plane expiry acknowledgement.
    shutil.copyfile(dst / 'experiments/tailscale-slice/src/cleanup.rs', node / 'src/end134.rs')
    shutil.copyfile(ROOT / 'src/lab.rs', node / 'src/lab134.rs')
    with (node / 'src/lib.rs').open('a') as f:
        f.write('\nmod end134;\npub mod lab134;\n')
    edit(node / 'Cargo.toml', {'[dependencies]': after('ts_capabilityversion = "=0.8.1"\nts_http_util = "=0.8.1"')})
    lock = (dst / 'Cargo.lock').read_text()
    head, sep, tail = lock.partition('name = "sing-box-tailscale-node"')
    check(sep and ' "ts_control",' in tail)
    tail = tail.replace(' "ts_control",', ' "ts_capabilityversion",\n "ts_control",\n "ts_http_util",', 1)
    (dst / 'Cargo.lock').write_text(head + sep + tail)
    edit(dst / 'crates/engine/src/engine_tunnel.rs', {'pub(crate) async fn tailscale_node(': public})
    edit(ep / 'native.rs', {
        'fn preflight(': lambda line: 'pub ' + line,
        'let network = Underlay::new(host.clone(), host);':
            before('        sdk_guard(&options.hostname, Underlay::new(host.clone(), host.clone()));')
    })
    native = (ep / 'native.rs').read_text()
    check('pub(super) struct Native {' in native)
    native = native.replace('    node: Arc<Node>,', '    pub(super) node: Arc<Node>,', 1)
    (ep / 'native.rs').write_text(native)
    with (ep / 'native.rs').open('a') as f:
        f.write('\nuse native_ts::lab134::set_underlay as sdk_guard;\n')
    edit(ep / 'backend.rs', {'fn select_native(': lambda line: 'pub ' + line})
    with (ep / 'backend.rs').open('a') as f:
        f.write("""
impl TailscaleEndpoint {
    pub fn lab134_node(&self) -> Option<&native_ts::node::Node> {
        match &self.0 { Backend::Rust(n) => Some(&n.node), _ => None }
    }
}
""")
    with (ep / 'mod.rs').open('a') as f:
        f.write('\npub use native_ts::lab134;\npub use backend::select_native;\npub use native::preflight;\n')
    edit(node / 'src/node/map.rs', {'    listen: u16,': lambda line: '    pub(super) ' + line.strip() + '\n'})
    edit(node / 'src/node/mod.rs', {
        'let mut pending = Pending(Some(network.clone()));':
            before('        crate::lab134::arm(&cfg);'),
        # Production close path is Node::close() -> force_shutdown (the
        # session task in native.rs); Node::shutdown(self) is never called
        # through Arc<Node>, so anchoring there left close_ack unset.
        'let outcome = self.device.force_shutdown(Some(SHUTDOWN)).await;':
            after('        crate::lab134::closed(self.policy.listen, matches!(outcome, ShutdownStatus::Success));')
    })
    # Port mapping is out of scope: lab134::allows is always false, so the
    # worker returns before sending any mapping request to the gateway.
    edit(node / 'src/node/portmap_io.rs', {
        'let route = std::process::Command::new("/sbin/route")':
            after('            .env_clear()'),
        'tokio::spawn(async move {':
            after('        let _held = crate::lab134::worker(port);'),
        'if let Ok(mut worker) = Worker::new(':
            before('        if !crate::lab134::allows(port, ip) { return; }'),
        'while let Some(action) = actions.pop() {':
            after('            if crate::lab134::stopping() { break; }'),
        '_ = tokio::time::sleep(Duration::from_secs(delay.into())) => {}':
            before('                        _ = crate::lab134::stop_signal() => break,')
    })
    examples = box / 'examples'
    examples.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / 'src/main.rs', examples / 'tailscale_134.rs')
    for role in ('a', 'b'):
        shutil.copyfile(ROOT / 'configs' / (role+'.json'), examples / (role+'.json'))
