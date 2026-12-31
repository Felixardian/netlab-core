"""Build-only instrumentation of an authenticated, disposable batch 133 copy."""
from hashlib import sha256
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]
BASE = '2f567f78db610b34db4743ad47059fa1d5bdc7fa4d97997349f17895880b1220'
CONFIGS = {'a': 'bbf28899a81b975b4c0c4669752e3aadcffc4c647cff4424c5b6a81d52eff608',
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
            if src.is_file() and src.name != '.DS_Store':
                files.append(src.relative_to(repo))
    check(len(files) == 1029)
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
        lines = path.read_text().splitlines(keepends=True)
        for n, transform in changes.items():
            lines[n-1] = transform(lines[n-1])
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
    edit(node / 'Cargo.toml', {9: after('ts_capabilityversion = "=0.8.1"\nts_http_util = "=0.8.1"')})
    edit(box / 'Cargo.toml', {56: after('webpki-roots = "=1.0.12"')})
    edit(dst / 'Cargo.lock', {5110: before(' "webpki-roots",'),
                              5489: before(' "ts_capabilityversion",'),
                              5492: before(' "ts_http_util",')})
    edit(dst / 'crates/engine/src/engine_tunnel.rs', {223: public})
    edit(ep / 'native.rs', {
        63: lambda line: 'pub ' + line,
        139: lambda line: '    pub(super) ' + line.strip() + '\n',
        163: before('        sdk_guard(&options.hostname, Underlay::new(host.clone(), host.clone()));')
    })
    with (ep / 'native.rs').open('a') as f:
        f.write('\nuse native_ts::lab134::set_underlay as sdk_guard;\n')
    edit(ep / 'backend.rs', {15: lambda line: 'pub ' + line})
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
    edit(node / 'src/node/map.rs', {94: lambda line: '    pub(super) ' + line.strip() + '\n'})
    edit(node / 'src/node/mod.rs', {
        123: before('        crate::lab134::arm(&cfg);'),
        281: lambda line: '        let outcome = ' + line.strip() + '\n',
        282: after('        crate::lab134::closed(self.policy.listen, matches!(outcome, ShutdownStatus::Success));')
    })
    # Gate the real worker on the exact private gateway and the two allowed ports.
    # Observe actual grant/renew/delete replies. Stop before invalidating the underlay.
    edit(node / 'src/node/portmap_io.rs', {
        50: lambda line: line.rstrip() + '.env_clear()\n',
        68: before('    let guard = crate::lab134::worker(port);'),
        69: before('        let _held = guard;'),
        75: before('        if !crate::lab134::allows(port, ip) { return; }'),
        235: lambda line: '''                let reply = timeout(WAIT, self.map(protocol, 0)).await;
                let ok = matches!(reply, Ok(Ok((addr, 0))) if protocol == Protocol::Upnp
                     || addr.port() == 0 && protocol == Protocol::NatPmp
                     || Some((protocol, addr)) == self.lease);
                crate::lab134::released(self.port, ok);
''',
        248: before('            if crate::lab134::stopping() { break; }'),
        260: before('                    crate::lab134::attempt(self.port);'),
        262: before('                            crate::lab134::grant(self.port, protocol, addr, ttl);'),
        272: before('                            crate::lab134::uncertain(self.port);'),
        285: before('                        _ = crate::lab134::stop_signal() => break,'),
        291: before('                        crate::lab134::uncertain(self.port);')
    })
    with (node / 'src/node/portmap_io.rs').open('a') as f:
        f.write('\npub(crate) fn check134() -> bool { gateway().is_some_and(|ip| crate::lab134::allows(45134, ip)) }\n')
    with (node / 'src/node/mod.rs').open('a') as f:
        f.write('\npub fn check134() -> bool { portmap_io::check134() }\n')
    examples = box / 'examples'
    examples.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / 'src/main.rs', examples / 'tailscale_134.rs')
    for role in ('a', 'b'):
        shutil.copyfile(ROOT / 'configs' / (role+'.json'), examples / (role+'.json'))
