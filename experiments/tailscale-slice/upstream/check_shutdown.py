"""Run offline comparisons in scratch copies, never modify Cargo's registry or the real lock."""
from pathlib import Path
import argparse
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
# Shared build queues can take much longer than an individual actor case.
BUILD_TIMEOUT = int(os.environ.get("SLICE_BUILD_TIMEOUT", "1200"))
CACHE = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "cache"
PACKAGES = {
    "ts_netcheck-0.8.1": "fffb71fe6601dd8d9864b4f35ff979a341ebe5080246ed35fd8eb26663743972",
    "ts_control-0.8.1": "6d199b3b1eee580c5946c7178070624b6136e4aa5dae61f4361604fb00c3f856",
    "tailscale-0.8.1": "d24ff7bfeedaf9bf8c3b198a9d306843f939df610bbc8c6b97d104a7c4f7a6da",
    "ts_runtime-0.8.1": "92fa818c20bf8e469031ffa77e5f23a0e3e0cc28e9140a0c9de51492db522476",
    "ts_dataplane-0.8.1": "dac0f737c249d029e498380120bc92e1ccc382acde54adfa868c7b7e528b9102",
    "ts_derp-0.8.1": "0cfb8eb7cb2a469a55f42f5b2986ee128c8ef35a820bbf463dd3d2fd26d795fd",
    "kameo-0.21.1": "aea00bfc3709c5b95be7c9a93289d0c3ff42cf9a3b77d532387242992705bca7",
}


def unpack(directory, package, digest):
    for path in CACHE.glob("*/" + package + ".crate"):
        if hashlib.sha256(path.read_bytes()).hexdigest() == digest:
            break
    else:
        raise SystemExit("Missing verified crate in the offline cache: " + package)
    with tarfile.open(path) as tar:
        for entry in tar:
            if not entry.isfile():
                continue
            name = Path(entry.name)
            if name.parts[0] != package or ".." in name.parts:
                raise ValueError("unexpected archive path")
            dest = directory / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(tar.extractfile(entry).read())


def sources(root):
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and path.relative_to(root).parts[0] in ("src", "Cargo.toml", "README.md")
    }


def copy_bridge(app):
    # Mirror the sibling path dependency. Only source and build manifests.
    for src, dest in [(ROOT / "bridge", app / "bridge"),
                      (ROOT.parent / "portmap", app.parent / "portmap")]:
        for rel, data in sources(src).items():
            (dest / rel).parent.mkdir(exist_ok=True, parents=True)
            (dest / rel).write_bytes(data)
def copy_logic(directory):
    # The slice is still an independent workspace. Copy only build inputs
    # for its seven sibling path dependencies, never their target trees.
    for crate in ("acl", "endpoint-config", "exit-node", "magicdns",
                  "peer-state", "portmap", "subnet-router"):
        for rel, data in sources(ROOT.parent / crate).items():
            dest = directory / crate / rel
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(data)


def verify(directory):
    # Apply the exact upstream diff to *fresh*, checksum-verified releases.
    # Reject local drift before adding any test-only instrumentation.
    subprocess.run(["git", "apply", "--no-index", str(HERE / "shutdown.patch"),
                    str(HERE / "node.patch")],
                   cwd=directory, check=True)
    subprocess.run(["git", "apply", "--no-index", str(HERE / "android.patch")],
                   cwd=directory, check=True)
    subprocess.run(["git", "apply", "--no-index", str(HERE / "endpoint.patch")],
                   cwd=directory, check=True)
    for package in PACKAGES:
        local = ROOT / "forks" / package
        if sources(directory / package) != sources(local):
            raise SystemExit("Local fork differs from verified release plus patches: " + package)
        name = package.rsplit("-", 1)[0]
        tree = subprocess.check_output(
            ["cargo", "tree", "--offline", "--locked", "--depth", "0", "-i", name],
            cwd=ROOT, text=True)
        if f"({local})" not in tree:
            raise SystemExit("Local fork not selected: " + package)
        print("verified", package, flush=True)


def run(directory, mode, repeat):
    directory.mkdir()
    for package, digest in PACKAGES.items():
        unpack(directory, package, digest)
    if mode == "fixed":
        verify(directory)
        # Build only the verified source inputs. Never copy build output or local state.
        for package in PACKAGES:
            for path, data in sources(ROOT / "forks" / package).items():
                (directory / package / path).write_bytes(data)
    copy_logic(directory)
    app = directory / "app"
    app.mkdir()
    copy_bridge(app)
    if mode == "fixed":
        shutil.copytree(ROOT / "src", app / "src")
    else:
        # Pristine releases have no Android API. Only run the historical actor
        # harness against them; never link the new application to unpatched code.
        (app / "src").mkdir()
        (app / "src/lib.rs").write_text("// Original actor harness only.\n")
    shutil.copyfile(ROOT / "Cargo.lock", app / "Cargo.lock")
    manifest = (ROOT / "Cargo.toml").read_text()
    if mode == "original":
        # Only the candidate SDK has the opt-in node constructor and test driver.
        manifest = manifest.replace(', features = ["offline-node"]', '')
        lib = app / "src/lib.rs"
        lib.write_text(lib.read_text().replace("pub mod node;", ""))
    manifest = manifest.replace('path = "forks/', 'path = "../')
    # Keep all seven release folders at the same depth as the real forks.
    # Their bridge path is relative to the original fork directories.
    if mode == "fixed":
        for package in PACKAGES:
            path = directory / package / "Cargo.toml"
            path.write_text(path.read_text().replace('path = "../../bridge"', 'path = "../app/bridge"'))
    (app / "Cargo.toml").write_text(manifest)
    src = directory / "ts_runtime-0.8.1" / "src"
    shutil.copyfile(HERE / "actor_cases.rs", src / "actor_cases.rs")
    (src / "actor_cases").mkdir()
    shutil.copyfile(HERE / "order_cases.rs", src / "actor_cases/order_cases.rs")
    with (src / "lib.rs").open("a") as f:
        f.write('\n#[doc(hidden)] pub mod actor_cases;\n')
    (app / "src/bin").mkdir()
    (app / "src/bin/actor-cases.rs").write_text(
        'fn main() { ts_runtime::actor_cases::run(); }\n')
    print(mode, flush=True)
    # Both builds use the same set of dependency versions.
    # Execute through Cargo in the corresponding source tree, even when both
    # variants share a build cache. Never pick a binary by its filename alone.
    command = ["cargo", "run", "--offline", "--quiet", "--bin", "actor-cases", "--", mode]
    first = subprocess.check_output(command, cwd=app, timeout=BUILD_TIMEOUT)
    print(first.decode(), end="", flush=True)
    if mode == "fixed":
        if b"threaded runtime-drop rounds=32 released=32 panics=0" not in first:
            raise SystemExit("missing post-drop verdict")
        for _ in range(1, repeat):
            result = subprocess.check_output(command, cwd=app, timeout=BUILD_TIMEOUT)
            if result != first:
                raise SystemExit("inconsistent candidate results")
        print(f"candidate runs={repeat} identical post-drop verdicts", flush=True)
    if mode == "original":
        return
    subprocess.run(["cargo", "check", "--offline", "--locked", "--bin", "tailscale-slice"],
                   cwd=app, check=True, timeout=BUILD_TIMEOUT)


if __name__ == "__main__":
    [os.environ.pop(k,None) for k in list(os.environ) if k.startswith("TS_") and k.endswith("KEY")]
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=1, help="candidate runs including the first")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    with tempfile.TemporaryDirectory(prefix="slice-check-") as tmp:
        os.environ.setdefault("CARGO_TARGET_DIR", str(Path(tmp) / "target"))
        if args.verify_only:
            for package, digest in PACKAGES.items():
                unpack(Path(tmp), package, digest)
            verify(Path(tmp))
            raise SystemExit(0)
        for variant in ("original", "fixed"):
            run(Path(tmp) / variant, variant, args.repeat)
