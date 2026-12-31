#!/usr/bin/env python3
"""Build the locked test executable once, repeat just the offline identity suite."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def build(env):
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "--lib", "--no-run",
         "--message-format=json"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, check=False,
    )
    if result.returncode:
        raise SystemExit("offline test build failed")
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact"
                and item["target"]["name"] == "tailscale_slice"
                and item["profile"]["test"] and item.get("executable")):
            return item["executable"]
    raise SystemExit("missing offline test executable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=50)
    count = parser.parse_args().repeat
    if count < 1:
        parser.error("--repeat must be positive")
    allowed = ("HOME", "PATH", "LANG", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME",
               "CARGO_TARGET_DIR")
    env = {k: os.environ[k] for k in allowed if k in os.environ}
    executable = build(env)
    total = 0
    for index in range(1, count + 1):
        with tempfile.TemporaryDirectory(prefix="slice-check-") as root:
            result = subprocess.run(
                [executable, "identity::", "--quiet", "--test-threads=4"],
                cwd=root, env={"TMPDIR": root}, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, timeout=90, check=False,
            )
            summary = re.search(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored;",
                                result.stdout)
            if (result.returncode or not summary or int(summary[1]) == 0
                    or any(Path(root).iterdir())):
                raise SystemExit(f"offline identity check failed or left files at round {index}")
            total += int(summary[1])
        if index % 10 == 0 or index == count:
            print(f"offline identity {index}/{count}, {total} passed, no residue",
                  flush=True)


if __name__ == "__main__":
    main()
