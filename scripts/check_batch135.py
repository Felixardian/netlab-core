#!/usr/bin/env python3
"""Repeat only batch 135 offline tests. Run in the kernel root with Go and Cargo on PATH."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GO = ROOT / "crates/endpoint/tsnet-go"
EXPECTED = {"endpoint": 2, "option": 1, "platform": 1, "tls": 3, "tunnel": 5}
ENV = dict(os.environ, CARGO_NET_OFFLINE="true", GOPROXY="off",
           GOTOOLCHAIN="local", GOWORK="off")
for name in ("SING_BOX_TSNET_LIB", "SING_BOX_TAILSCALE_BACKEND", "TS_AUTHKEY", "TS_AUTH_KEY"):
    ENV.pop(name, None)


def checked(argv, directory=ROOT, timeout=1800):
    result = subprocess.run(argv, cwd=directory, env=ENV, timeout=timeout,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise SystemExit(f"{Path(argv[0]).name} failed ({result.returncode})")
    return result.stdout


def build():
    args = ["cargo", "test", "--offline", "--locked", "--lib", "--no-run",
            "--message-format=json"]
    for crate in [*EXPECTED, "netstack"]:
        args += ["-p", "sing-box-" + crate]
    found = {}
    for line in checked(args).splitlines():
        if not line.startswith("{"):
            continue
        obj = json.loads(line)
        name = obj.get("target", {}).get("name")
        if name in EXPECTED and obj.get("executable") and obj.get("profile", {}).get("test"):
            found[name] = obj["executable"]
    if set(found) != set(EXPECTED):
        raise SystemExit("missing test executables: " + str(sorted(set(EXPECTED)-set(found))))
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=50)
    opts = parser.parse_args()
    if opts.repeat < 1:
        parser.error("--repeat must be positive")
    bins = build()
    with tempfile.TemporaryDirectory(prefix="batch135-") as temp:
        exe = str(Path(temp) / "sidecar.test")
        checked(["go", "test", "-mod=readonly", "-c", "-o", exe, "."], GO)
        count = 0
        for i in range(1, opts.repeat+1):
            for name, expected in EXPECTED.items():
                output = checked([bins[name], "batch135", "--test-threads=1"], timeout=45)
                if f"test result: ok. {expected} passed; 0 failed; 0 ignored;" not in output:
                    raise SystemExit(f"round {i} {name} test inventory mismatch")
                count += expected
            output = checked([exe, "-test.v", "-test.run=^TestBatch135"], GO, timeout=30)
            if len(re.findall(r"^--- PASS: TestBatch135", output, re.M)) != 5 or "SKIP:" in output:
                raise SystemExit(f"round {i} Go inventory mismatch")
            count += 5
            print(f"round={i} rust=12 go=5 cumulative={count}", flush=True)


if __name__ == "__main__":
    main()
