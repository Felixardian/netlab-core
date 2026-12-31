"""Exercise the three path crates' library tests using the experiment's offline graph."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile

from check_shutdown import PACKAGES, ROOT, copy_bridge, copy_logic, sources


def check(work):
    # Work on copies. The published manifests include dev-only dependencies for
    # examples, doctests and integration tests absent from the local library slice.
    work.mkdir()
    shutil.copyfile(ROOT / "Cargo.lock", work / "Cargo.lock")
    manifest = (ROOT / "Cargo.toml").read_text()
    copy_bridge(work)
    copy_logic(work.parent)
    packages = [p for p in PACKAGES if p.startswith("ts_")]
    members = ", ".join(f'"forks/{p}"' for p in packages)
    manifest = manifest.replace('members = ["bridge"]', '')
    excluded = ", ".join(f'"forks/{p}"' for p in PACKAGES if p not in packages)
    manifest = re.sub(r"(?m)^exclude = .*$",
                      f'members = ["bridge", {members}]\nexclude = [{excluded}]', manifest)
    (work / "Cargo.toml").write_text(manifest)
    shutil.copytree(ROOT / "src", work / "src")
    for package in PACKAGES:
        dst = work / "forks" / package
        for rel, data in sources(ROOT / "forks" / package).items():
            (dst / rel).parent.mkdir(exist_ok=True, parents=True)
            (dst / rel).write_bytes(data)
        if package not in packages:
            continue
        path = dst / "Cargo.toml"
        text = re.sub(r"(?ms)^\[dev-dependencies\.(?:reqwest|tokio-test|tokio|ts_control_serde)\]\n.*?(?=^\[)",
                      "", path.read_text())
        # Workspace members resolve optional features too. Keep the experiment's
        # locked feature set and avoid fetching unused telemetry/console backends.
        if package.startswith("ts_runtime-"):
            text = re.sub(r'(?ms)^console = .*?(?=^\[lib\])', 'console = []\notel = []\n\n', text)
        path.write_text(text)
    # Select only fork library tests. The app persistence suite writes files.
    args = ["cargo", "test", "--offline", "--locked", "--lib"]
    for name in packages:
        args.extend(["-p", name.rsplit("-", 1)[0]])
    subprocess.run(args, cwd=work, timeout=1200, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="slice-libs-") as tmp:
        os.environ.setdefault("CARGO_TARGET_DIR", str(Path(tmp) / "target"))
        check(Path(tmp) / "app")
