"""Repeat offline and loopback-only checks, using the test binaries built by Cargo."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--node", type=Path, required=True)
parser.add_argument("--endpoint", type=Path)
parser.add_argument("--engine", type=Path)
parser.add_argument("--mock", type=Path)
parser.add_argument("--repeat", type=int, default=50)
args = parser.parse_args()
if not 1 <= args.repeat <= 100 or ((args.engine or args.endpoint) and not args.mock):
    parser.error("provide --mock when testing the sidecar and use 1 to 100 repeats")

env = {"PATH": os.defpath, "SING_BOX_TAILSCALE_BACKEND": "go"}
if args.mock:
    env["SING_BOX_TSNET_LIB"] = str(args.mock.resolve(strict=True))

def run(path, *filters, minimum=1):
    proc = subprocess.run([str(path.resolve(strict=True)), "--quiet", *filters],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=90)
    result = [s for s in proc.stdout.splitlines() if s.startswith("test result: ok.")]
    if proc.returncode or not result:
        # Do not copy raw application traces into CI or delivery logs.
        failed = [s.split()[0] for s in proc.stdout.splitlines() if s.endswith(" --- FAILED")]
        sys.exit(f"{path.name}: failed {failed}, exit {proc.returncode}")
    count = int(result[-1].split()[3])
    if count < minimum:
        sys.exit(f"unexpected empty/partial selection: {path.name}, {count}")
    return count

total = 0
for i in range(1, args.repeat+1):
    counts = [run(args.node, "node::", minimum=17)]
    if args.endpoint:
        counts += [run(args.endpoint, "tailscale::", minimum=10),
                   run(args.endpoint, "--ignored", "tailscale::tests::mock_sidecar_full_path")]
    if args.engine:
        counts += [run(args.engine, "--ignored", "tailscale_no_upstream_uses_kernel_dns_without_recursion")]
    total += sum(counts)
    print(f"round={i} passed={counts} cumulative={total}", flush=True)
