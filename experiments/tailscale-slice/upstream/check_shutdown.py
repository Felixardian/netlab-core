"""Run offline comparisons in scratch copies, never modify Cargo's registry or the real lock."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CACHE = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry" / "cache"
PACKAGES = {
    "ts_runtime-0.8.1": "92fa818c20bf8e469031ffa77e5f23a0e3e0cc28e9140a0c9de51492db522476",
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


def run(directory, mode):
    directory.mkdir()
    for package, digest in PACKAGES.items():
        unpack(directory, package, digest)
    if mode == "fixed":
        subprocess.run(["git", "apply", "--no-index", str(HERE / "shutdown.patch")],
                       cwd=directory, check=True)
    app = directory / "app"
    app.mkdir()
    shutil.copytree(ROOT / "src", app / "src")
    shutil.copyfile(ROOT / "Cargo.lock", app / "Cargo.lock")
    manifest = (ROOT / "Cargo.toml").read_text()
    manifest = manifest.replace("[dependencies]", '[dependencies]\nts_runtime = "=0.8.1"', 1)
    manifest += """
[patch.crates-io]
ts_runtime = { path = "../ts_runtime-0.8.1" }
kameo = { path = "../kameo-0.21.1" }
"""
    (app / "Cargo.toml").write_text(manifest)
    src = directory / "ts_runtime-0.8.1" / "src"
    shutil.copyfile(HERE / "actor_cases.rs", src / "actor_cases.rs")
    with (src / "lib.rs").open("a") as f:
        f.write('\n#[doc(hidden)] pub mod actor_cases;\n')
    (app / "src/bin").mkdir()
    (app / "src/bin/actor-cases.rs").write_text(
        '#[tokio::main(flavor = "current_thread")]\nasync fn main() { ts_runtime::actor_cases::run().await; }\n')
    print(mode, flush=True)
    # Only the temporary lock needs the two path sources.
    subprocess.run(["cargo", "run", "--offline", "--bin", "actor-cases", "--", mode],
                   cwd=app, check=True, timeout=1200)
    subprocess.run(["cargo", "check", "--offline", "--locked", "--bin", "tailscale-slice"],
                   cwd=app, check=True, timeout=1200)


if __name__ == "__main__":
    os.environ.pop("TS_AUTH_KEY", None)
    with tempfile.TemporaryDirectory(prefix="slice-check-") as tmp:
        os.environ.setdefault("CARGO_TARGET_DIR", str(Path(tmp) / "target"))
        for variant in ("original", "fixed"):
            run(Path(tmp) / variant, variant)
