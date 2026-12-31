"""Restore the SDK build inputs from the verified 0.8.1 Cargo cache, offline."""
from pathlib import Path
import subprocess
import tempfile

from check_shutdown import HERE, PACKAGES, ROOT, sources, unpack


def main():
    package = "tailscale-0.8.1"
    target = ROOT / "forks" / package
    with tempfile.TemporaryDirectory(prefix="sdk-source-") as tmp, \
            tempfile.TemporaryDirectory(dir=target.parent, prefix=".sdk-") as staging:
        work = Path(tmp)
        unpack(work, package, PACKAGES[package])
        subprocess.run(["git", "apply", "--no-index", "--include=" + package + "/*",
                        str(HERE / "node.patch")], cwd=work, check=True)
        for patch in ("android.patch", "endpoint.patch"):
            subprocess.run(["git", "apply", "--no-index", "--allow-empty",
                            "--include=" + package + "/*", str(HERE / patch)],
                           cwd=work, check=True)
        built = sources(work / package)
        if b"pub async fn new_with_policy(" not in built[Path("src/lib.rs")]:
            raise SystemExit("SDK patch did not apply")
        if target.exists():
            if sources(target) != built:
                raise SystemExit("Existing SDK differs. Refusing to overwrite local changes.")
        else:
            stage = Path(staging) / "stage"
            for rel, data in built.items():
                path = stage / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            stage.rename(target)
    print("SDK offline reconstruction verified")


if __name__ == "__main__":
    main()
