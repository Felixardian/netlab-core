#!/usr/bin/env python3
"""Linux TUN direct comparison: ours vs official sing-box.

Origin runs in a network namespace behind a veth pair; the tested core
runs in the main namespace with a TUN inbound (auto_route) and direct
outbound. Client traffic to the origin IP must cross the TUN.
Requires root. Synthetic data only.
"""
from __future__ import annotations
import argparse, csv, json, math, socket, statistics, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from dataplane import ProcessSampler, free_port, read_exact, write_json, bootstrap_median

ORIGIN_IP = "10.99.0.2"
SIZE = 16 * 1024 * 1024

def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def setup_ns():
    sh("ip", "netns", "del", "benchorigin", check=False)
    sh("ip", "link", "del", "veth0", check=False)
    sh("ip", "netns", "add", "benchorigin")
    sh("ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
    sh("ip", "link", "set", "veth1", "netns", "benchorigin")
    sh("ip", "addr", "add", "10.99.0.1/24", "dev", "veth0")
    sh("ip", "link", "set", "veth0", "up")
    sh("ip", "netns", "exec", "benchorigin", "ip", "addr", "add", "10.99.0.2/24", "dev", "veth1")
    sh("ip", "netns", "exec", "benchorigin", "ip", "link", "set", "veth1", "up")
    sh("ip", "netns", "exec", "benchorigin", "ip", "link", "set", "lo", "up")

def teardown_ns():
    sh("ip", "netns", "del", "benchorigin", check=False)
    sh("ip", "link", "del", "veth0", check=False)

def workload(kind, tcp_port, udp_port, size=SIZE):
    lat = []
    if kind in ("download", "upload"):
        s = socket.create_connection((ORIGIN_IP, tcp_port), 10)
        if kind == "download":
            s.sendall(f"D {size}\n".encode()); read_exact(s, size)
        else:
            payload = b"U" * size; s.sendall(f"U {size}\n".encode())
            for at in range(0, size, 65536): s.sendall(payload[at:at+65536])
            read_exact(s, 32)
        s.close(); return size, lat
    if kind == "reqresp64":
        s = socket.create_connection((ORIGIN_IP, tcp_port), 10)
        for _ in range(256):
            t = time.perf_counter_ns(); s.sendall(b"Q 64\n" + b"R" * 64)
            read_exact(s, 64); lat.append((time.perf_counter_ns() - t) / 1e6)
        s.close(); return 256 * 64, lat
    if kind == "udp":
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(5)
        for seq in range(256):
            payload = seq.to_bytes(4, "big") + b"U" * 1196
            t = time.perf_counter_ns(); u.sendto(payload, (ORIGIN_IP, udp_port))
            while True:
                resp, _ = u.recvfrom(65535)
                if resp == payload:
                    lat.append((time.perf_counter_ns() - t) / 1e6); break
        u.close(); return 256 * 1200, lat
    raise ValueError(kind)

def trial(version, kind, binary, root, idx):
    tcp_port, udp_port = free_port(), free_port()
    procs = []
    try:
        origin = subprocess.Popen(["ip", "netns", "exec", "benchorigin", sys.executable,
            str(Path(__file__).parent / "dataplane.py"), "--role", "origin",
            "--bind", "0.0.0.0", "--tcp-port", str(tcp_port), "--udp-port", str(udp_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(origin); time.sleep(0.5)
        cfg = {"log": {"disabled": True},
               "inbounds": [{"type": "tun", "tag": "tun", "mtu": 1500,
                             "address": ["172.19.0.1/30"], "auto_route": True}],
               "outbounds": [{"type": "direct", "tag": "direct"}],
               "route": {"auto_detect_interface": True, "final": "direct"}}
        write_json(root / "tun.json", cfg)
        log = open(root / f"tun-{version}-{kind}-{idx}.log", "wb")
        core = subprocess.Popen([str(binary), "run", "-c", str(root / "tun.json")],
                                stdout=log, stderr=log)
        procs.append(core)
        # wait for TUN route to take effect
        deadline = time.monotonic() + 15
        while True:
            if core.poll() is not None: raise RuntimeError(f"core exited {core.returncode}")
            try:
                workload("reqresp64", tcp_port, udp_port); break
            except OSError:
                if time.monotonic() > deadline: raise
                time.sleep(0.3)
        workload(kind, tcp_port, udp_port, size=1024 * 1024)  # warmup
        sampler = ProcessSampler(core.pid)
        with sampler:
            started = time.perf_counter_ns()
            transferred, lat = workload(kind, tcp_port, udp_port)
            elapsed = time.perf_counter_ns() - started
        p99 = sorted(lat)[max(0, math.ceil(len(lat) * .99) - 1)] if lat else elapsed / 1e6
        return {"version": version, "workload": kind, "trial": idx, "bytes": transferred,
                "wall_ns": elapsed, "throughput_bps": transferred * 1e9 / elapsed,
                "cpu_ns": sampler.cpu_ns, "cpu_ns_per_gb": sampler.cpu_ns * (1 << 30) / max(transferred, 1),
                "peak_rss_bytes": sampler.peak_rss, "p99_ms": p99, "status": "ok"}
    except Exception as exc:
        return {"version": version, "workload": kind, "trial": idx, "bytes": 0, "wall_ns": 0,
                "throughput_bps": "", "cpu_ns": "", "cpu_ns_per_gb": "", "peak_rss_bytes": "",
                "p99_ms": "", "status": f"error:{type(exc).__name__}:{exc}"}
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=3)
                except subprocess.TimeoutExpired: p.kill(); p.wait()
        time.sleep(0.5)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ours", type=Path, required=True)
    ap.add_argument("--official", type=Path, required=True)
    ap.add_argument("--output", type=Path, default=Path("bench-out"))
    ap.add_argument("--rounds", type=int, default=6)
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    setup_ns()
    raw = []
    try:
        with tempfile.TemporaryDirectory(dir=args.output) as work:
            root = Path(work)
            for kind in ("download", "upload", "reqresp64", "udp"):
                order = ["ours", "official"]
                for idx in range(1, args.rounds + 1):
                    if idx % 2 == 0: order.reverse()
                    for version in order:
                        binary = args.ours if version == "ours" else args.official
                        raw.append(trial(version, kind, binary, root, idx))
                        print(raw[-1], flush=True)
    finally:
        teardown_ns()
    fields = list(raw[0].keys())
    with (args.output / "tun-raw.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(raw)
    lines = ["| TUN workload | ours Gbit/s | official Gbit/s | throughput vs official | CPU/GB vs official | peak RSS ours/official MiB | p99 ms ours/official | status |",
             "|---|---:|---:|---:|---:|---:|---:|---|"]
    for kind in ("download", "upload", "reqresp64", "udp"):
        def vals(version, metric):
            return [float(r[metric]) for r in raw if r["workload"] == kind and r["version"] == version and r["status"] == "ok"]
        o, f = vals("ours", "throughput_bps"), vals("official", "throughput_bps")
        if len(o) >= 6 and len(f) >= 6:
            t_o, t_f = statistics.median(o) / 1e9, statistics.median(f) / 1e9
            c_o, c_f = statistics.median(vals("ours", "cpu_ns_per_gb")), statistics.median(vals("official", "cpu_ns_per_gb"))
            lines.append(f"| {kind} | {t_o:.3f} | {t_f:.3f} | {(t_o/t_f-1)*100:+.1f}% | {(c_o/c_f-1)*100 if c_f else float('nan'):+.1f}% | {statistics.median(vals('ours','peak_rss_bytes'))/1048576:.1f}/{statistics.median(vals('official','peak_rss_bytes'))/1048576:.1f} | {statistics.median(vals('ours','p99_ms')):.3f}/{statistics.median(vals('official','p99_ms')):.3f} | measured |")
        else:
            lines.append(f"| {kind} | | | | | | | unmeasured ours={len(o)} official={len(f)} |")
    (args.output / "tun-summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
