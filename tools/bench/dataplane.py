#!/usr/bin/env python3
"""Batch-8 four-process loopback data-plane harness.

The parent is the load client.  Each trial starts a fresh origin process,
proxy-server process, and tested sing-box process.  The proxy server is an
official beta.6 sing-box inbound for protocol cases, or a plain TCP/UDP relay
for the direct case.  All values are synthetic and generated here.

This program fails closed when the host refuses loopback sockets.  It never
changes the source tree and it never reads test fixtures.
"""
from __future__ import annotations
import argparse, csv, ctypes as ct, hashlib, json, math, os, random, select
import signal, socket, statistics, subprocess, sys, tempfile, threading, time
from pathlib import Path

HOST = "127.0.0.1"
SYNTHETIC_PASSWORD = "batch8-local-password"
SYNTHETIC_UUID = "00000000-0000-4000-8000-000000000008"
CHUNK = 64 * 1024
DEFAULT_PROTOCOLS = ("direct", "shadowsocks", "trojan", "vmess", "hysteria2")
DEFAULT_WORKLOADS = ("download", "upload", "reqresp64", "new_conn", "udp")


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def write_json(path: Path, obj: object) -> None:
    path.write_text(json.dumps(obj, separators=(",", ":")) + "\n")


def loopback_probe(out: Path) -> list[dict[str, str]]:
    out.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, str]] = []
    cases = ((socket.AF_INET, "ipv4", HOST), (socket.AF_INET6, "ipv6", "::1"))
    for family, family_name, host in cases:
        for kind, kind_name in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
            s = None
            start = time.time_ns()
            try:
                s = socket.socket(family, kind)
                s.settimeout(1.0)
                s.bind((host, 0))
                address = s.getsockname()
                rows.append(dict(ts_ns=str(start), family=family_name, proto=kind_name,
                                 operation="bind", status="ok", detail=repr(address)))
                if kind == socket.SOCK_STREAM:
                    s.listen(1)
                    c = socket.socket(family, kind)
                    c.settimeout(1.0)
                    c.connect(address)
                    peer, _ = s.accept()
                    peer.close(); c.close()
                    rows.append(dict(ts_ns=str(time.time_ns()), family=family_name,
                                     proto=kind_name, operation="connect_accept",
                                     status="ok", detail=repr(address)))
                else:
                    c = socket.socket(family, kind)
                    c.settimeout(1.0); c.bind((host, 0)); c.sendto(b"batch8", address)
                    payload, peer = s.recvfrom(64); c.close()
                    rows.append(dict(ts_ns=str(time.time_ns()), family=family_name,
                                     proto=kind_name, operation="send_recv",
                                     status="ok", detail=f"{payload!r} from {peer!r}"))
            except OSError as exc:
                rows.append(dict(ts_ns=str(time.time_ns()), family=family_name,
                                 proto=kind_name, operation="probe", status="error",
                                 detail=f"{type(exc).__name__}: {exc}"))
            finally:
                if s is not None: s.close()
    p = out / "batch8-loopback-probe.csv"
    with p.open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=("ts_ns", "family", "proto", "operation", "status", "detail"))
        writer.writeheader(); writer.writerows(rows)
    return rows


class TaskInfo(ct.Structure):
    _fields_ = [(x, ct.c_uint64) for x in "vm rss user sys tu ts".split()] + [
        (x, ct.c_int32) for x in
        "policy faults pagein cow sent received mach unix sw threads running pri".split()
    ]


class ProcessSampler:
    def __init__(self, pid: int):
        self.pid = pid
        self.peak_rss = 0
        self.start = self.read()
        self.end = self.start
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def read(self):
        if sys.platform.startswith("linux"):
            stat = Path(f"/proc/{self.pid}/stat").read_text().split()
            ticks = os.sysconf("SC_CLK_TCK")
            cpu = (int(stat[13]) + int(stat[14])) * 1_000_000_000 // ticks
            rss = 0
            for line in Path(f"/proc/{self.pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
            return (cpu, rss)
        result = TaskInfo()
        lib = ct.CDLL("/usr/lib/libproc.dylib")
        got = lib.proc_pidinfo(self.pid, 4, 0, ct.byref(result), ct.sizeof(result))
        if got != ct.sizeof(result):
            raise OSError(f"proc_pidinfo returned {got}")
        return (int(result.user + result.sys), int(result.rss))

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                current = self.read()
                self.peak_rss = max(self.peak_rss, current[1])
            except OSError:
                pass
            self.stop_event.wait(0.005)

    def __enter__(self):
        self.peak_rss = self.start[1]
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop_event.set(); self.thread.join(timeout=1)
        try: self.end = self.read()
        except OSError: self.end = self.start
        self.peak_rss = max(self.peak_rss, self.end[1])

    @property
    def cpu_ns(self) -> int:
        return int(self.end[0] - self.start[0])


def read_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(min(CHUNK, size - len(data)))
        if not chunk: raise RuntimeError("unexpected EOF")
        data.extend(chunk)
    return bytes(data)


def bridge(a: socket.socket, b: socket.socket) -> None:
    a.settimeout(0.5); b.settimeout(0.5)
    sockets = [a, b]
    try:
        while sockets:
            ready, _, _ = select.select(sockets, [], [], 0.5)
            for src in ready:
                dst = b if src is a else a
                try: data = src.recv(CHUNK)
                except socket.timeout: continue
                if not data: sockets.remove(src); dst.shutdown(socket.SHUT_WR); continue
                dst.sendall(data)
    except (OSError, RuntimeError):
        pass
    finally:
        a.close(); b.close()


def origin_tcp(port: int, host: str = HOST) -> None:
    server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port)); server.listen(128)
    def worker(conn: socket.socket) -> None:
        try:
          while True:
            command = bytearray()
            while not command.endswith(b"\n") and len(command) < 80:
                chunk = conn.recv(1)
                if not chunk: return
                command.extend(chunk)
            text = command.decode().strip().split()
            if len(text) != 2: return
            mode, length_text = text; length = int(length_text)
            if mode == "D":
                pattern = hashlib.sha256(b"batch8-download").digest()
                sent = 0
                while sent < length:
                    chunk = (pattern * ((min(CHUNK, length - sent) + 31) // 32))[:min(CHUNK, length - sent)]
                    conn.sendall(chunk); sent += len(chunk)
            elif mode == "U":
                digest = hashlib.sha256(); left = length
                while left:
                    data = conn.recv(min(CHUNK, left))
                    if not data: return
                    digest.update(data); left -= len(data)
                conn.sendall(digest.digest())
            elif mode == "Q":
                data = read_exact(conn, length); conn.sendall(data)
        finally:
            conn.close()
    while True:
        conn, _ = server.accept(); threading.Thread(target=worker, args=(conn,), daemon=True).start()


def origin_udp(port: int, host: str = HOST) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); server.bind((host, port))
    while True:
        data, peer = server.recvfrom(65535); server.sendto(data, peer)


def relay_server(tcp_port: int, udp_port: int, target_tcp: int, target_udp: int) -> None:
    tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((HOST, tcp_port)); tcp.listen(128)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind((HOST, udp_port))
    def accept_loop() -> None:
        while True:
            left, _ = tcp.accept(); right = socket.create_connection((HOST, target_tcp), 5)
            threading.Thread(target=bridge, args=(left, right), daemon=True).start()
    threading.Thread(target=accept_loop, daemon=True).start()
    last_peer = None
    while True:
        ready, _, _ = select.select([udp], [], [], 1.0)
        if not ready: continue
        payload, peer = udp.recvfrom(65535)
        if last_peer is None or peer != last_peer:
            last_peer = peer
        if peer == last_peer:
            forward = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); forward.settimeout(1)
            try:
                forward.sendto(payload, (HOST, target_udp)); response, _ = forward.recvfrom(65535)
                udp.sendto(response, peer)
            except OSError: pass
            finally: forward.close()


def socks_connect(proxy_port: int, target_port: int) -> socket.socket:
    sock = socket.create_connection((HOST, proxy_port), 5); sock.sendall(b"\x05\x01\x00")
    if read_exact(sock, 2) != b"\x05\x00": raise RuntimeError("SOCKS5 greeting failed")
    request = b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + target_port.to_bytes(2, "big")
    sock.sendall(request); head = read_exact(sock, 4)
    if head[1] != 0: raise RuntimeError(f"SOCKS5 connect failed {head[1]}")
    if head[3] == 1: read_exact(sock, 6)
    elif head[3] == 4: read_exact(sock, 18)
    elif head[3] == 3:
        name_len = read_exact(sock, 1)[0]; read_exact(sock, name_len + 2)
    return sock


def socks_udp_associate(proxy_port: int) -> tuple[socket.socket, tuple[str, int]]:
    control = socket.create_connection((HOST, proxy_port), 5); control.sendall(b"\x05\x01\x00")
    if read_exact(control, 2) != b"\x05\x00": raise RuntimeError("SOCKS5 greeting failed")
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = read_exact(control, 4)
    if head[1] != 0: raise RuntimeError(f"SOCKS5 UDP associate failed {head[1]}")
    if head[3] == 1: host = socket.inet_ntoa(read_exact(control, 4))
    elif head[3] == 4: host = socket.inet_ntop(socket.AF_INET6, read_exact(control, 16))
    else: host = read_exact(control, read_exact(control, 1)[0]).decode()
    port = int.from_bytes(read_exact(control, 2), "big")
    if host in ("0.0.0.0", "::"): host = HOST
    return control, (host, port)


def tcp_workload(kind: str, port: int, target: int, size: int = 16 * 1024 * 1024) -> tuple[int, list[float]]:
    started = time.perf_counter_ns(); latencies: list[float] = []; transferred = 0
    if kind in ("download", "upload"):
        sock = socks_connect(port, target)
        if kind == "download":
            sock.sendall(f"D {size}\n".encode()); read_exact(sock, size); transferred = size
        else:
            payload = b"U" * size; sock.sendall(f"U {size}\n".encode())
            for at in range(0, size, CHUNK): sock.sendall(payload[at:at + CHUNK])
            read_exact(sock, 32); transferred = size
        sock.close()
    elif kind == "reqresp64":
        sock = socks_connect(port, target)
        for _ in range(256):
            started_one = time.perf_counter_ns(); sock.sendall(b"Q 64\n" + b"R" * 64)
            read_exact(sock, 64); latencies.append((time.perf_counter_ns() - started_one) / 1e6); transferred += 64
        sock.close()
    elif kind == "new_conn":
        for _ in range(64):
            started_one = time.perf_counter_ns(); sock = socks_connect(port, target)
            sock.sendall(b"Q 64\n" + b"N" * 64); read_exact(sock, 64); sock.close()
            latencies.append((time.perf_counter_ns() - started_one) / 1e6); transferred += 64
    return transferred, latencies or [(time.perf_counter_ns() - started) / 1e6]


def udp_workload(port: int, relay: tuple[str, int], target_port: int) -> tuple[int, list[float]]:
    control, bind = socks_udp_associate(port); udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.settimeout(2)
    latencies: list[float] = []
    for sequence in range(256):
        payload = sequence.to_bytes(4, "big") + b"U" * 1196
        header = b"\x00\x00\x00\x01" + socket.inet_aton(HOST) + target_port.to_bytes(2, "big")
        started = time.perf_counter_ns(); udp.sendto(header + payload, bind)
        while True:
            response, _ = udp.recvfrom(65535)
            if response[10:] == payload:
                latencies.append((time.perf_counter_ns() - started) / 1e6); break
    udp.close(); control.close(); return 256 * 1200, latencies


def cert_files(directory: Path) -> tuple[Path, Path]:
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=local.test", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def server_config(protocol: str, port: int, origin_tcp_port: int, cert: Optional[Path], key: Optional[Path]) -> dict:
    inbound: dict = {"type": protocol, "tag": "in", "listen": HOST, "listen_port": port}
    if protocol == "shadowsocks":
        inbound.update(method="aes-128-gcm", password=SYNTHETIC_PASSWORD)
    elif protocol == "trojan":
        inbound.update(users=[{"password": SYNTHETIC_PASSWORD}], tls={"enabled": True,
                       "certificate_path": str(cert), "key_path": str(key), "server_name": "local.test"})
    elif protocol == "vmess":
        inbound.update(users=[{"uuid": SYNTHETIC_UUID}], tls={"enabled": True,
                       "certificate_path": str(cert), "key_path": str(key), "server_name": "local.test"})
    elif protocol == "hysteria2":
        inbound.update(users=[{"password": SYNTHETIC_PASSWORD}], tls={"enabled": True,
                       "certificate_path": str(cert), "key_path": str(key), "alpn": ["h3"]})
    return {"log": {"disabled": True}, "inbounds": [inbound],
            "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}


def kernel_config(protocol: str, port: int, server_port: int) -> dict:
    outbound: dict = {"type": "direct", "tag": "proxy"} if protocol == "direct" else {"type": protocol, "tag": "proxy", "server": HOST, "server_port": server_port}
    if protocol == "shadowsocks": outbound.update(method="aes-128-gcm", password=SYNTHETIC_PASSWORD)
    elif protocol == "trojan": outbound.update(password=SYNTHETIC_PASSWORD,
        tls={"enabled": True, "server_name": "local.test", "insecure": True})
    elif protocol == "vmess": outbound.update(uuid=SYNTHETIC_UUID,
        tls={"enabled": True, "server_name": "local.test", "insecure": True})
    elif protocol == "hysteria2": outbound.update(password=SYNTHETIC_PASSWORD,
        tls={"enabled": True, "server_name": "local.test", "insecure": True, "alpn": ["h3"]})
    inbound = {"type": "socks", "tag": "socks", "listen": HOST, "listen_port": port}
    return {"log": {"disabled": True}, "inbounds": [inbound], "outbounds": [outbound],
            "route": {"final": "proxy"}}


def wait_ready(proc: subprocess.Popen[bytes], port: int, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None: raise RuntimeError(f"process exited {proc.returncode}")
        try:
            s = socket.create_connection((HOST, port), 0.2); s.close(); return
        except OSError: time.sleep(0.02)
    raise TimeoutError(f"port {port} did not become ready")


def run_trial(version: str, protocol: str, workload: str, binary: Path, official: Path,
              root: Path, trial: int, output: Path) -> dict[str, object]:
    selected = official if version == "official" else binary
    origin_tcp_port, origin_udp_port = free_port(), free_port()
    kernel_port, proxy_port = free_port(), free_port()
    cert = key = None
    processes: list[subprocess.Popen[bytes]] = []
    root.mkdir(parents=True, exist_ok=True)
    logs = root / "logs"; logs.mkdir(exist_ok=True)
    try:
        origin_cmd = [sys.executable, str(Path(__file__).resolve()), "--role", "origin",
                      "--tcp-port", str(origin_tcp_port), "--udp-port", str(origin_udp_port)]
        processes.append(subprocess.Popen(origin_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_ready(processes[-1], origin_tcp_port)
        if protocol == "direct":
            proxy_cmd = [sys.executable, str(Path(__file__).resolve()), "--role", "relay",
                         "--tcp-port", str(proxy_port), "--udp-port", str(free_port()),
                         "--target-tcp", str(origin_tcp_port), "--target-udp", str(origin_udp_port)]
            proxy_udp_port = int(proxy_cmd[proxy_cmd.index("--udp-port") + 1])
            processes.append(subprocess.Popen(proxy_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            wait_ready(processes[-1], proxy_port)
            target_tcp, target_udp = proxy_port, proxy_udp_port
        else:
            cert, key = cert_files(root)
            write_json(root / "server.json", server_config(protocol, proxy_port, origin_tcp_port, cert, key))
            processes.append(subprocess.Popen([str(official), "run", "-c", str(root / "server.json")],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            proxy_udp_port = proxy_port
            target_tcp, target_udp = origin_tcp_port, origin_udp_port
            if protocol == "hysteria2": time.sleep(0.5)
            else: wait_ready(processes[-1], proxy_port)
        write_json(root / "kernel.json", kernel_config(protocol, kernel_port, proxy_port))
        processes.append(subprocess.Popen([str(selected), "run", "-c", str(root / "kernel.json")],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_ready(processes[-1], kernel_port)
        # Warmup is outside the measured window.
        if workload == "udp": udp_workload(kernel_port, (HOST, proxy_udp_port), target_udp)
        else: tcp_workload(workload, kernel_port, target_tcp, size=256 * 1024)
        sampler = ProcessSampler(processes[-1].pid)
        with sampler:
            started = time.perf_counter_ns()
            if workload == "udp": transferred, latencies = udp_workload(kernel_port, (HOST, proxy_udp_port), target_udp)
            else: transferred, latencies = tcp_workload(workload, kernel_port, target_tcp)
            elapsed = time.perf_counter_ns() - started
        return {"version": version, "protocol": protocol, "workload": workload, "trial": trial,
                "bytes": transferred, "wall_ns": elapsed, "throughput_bps": transferred * 1e9 / elapsed,
                "cpu_ns": sampler.cpu_ns, "cpu_ns_per_gb": sampler.cpu_ns * (1 << 30) / max(transferred, 1),
                "peak_rss_bytes": sampler.peak_rss, "p99_ms": sorted(latencies)[max(0, math.ceil(len(latencies) * .99) - 1)],
                "latencies_ms": ";".join(f"{x:.6f}" for x in latencies), "status": "ok"}
    except Exception as exc:
        return {"version": version, "protocol": protocol, "workload": workload, "trial": trial,
                "bytes": 0, "wall_ns": 0, "throughput_bps": "", "cpu_ns": "", "cpu_ns_per_gb": "",
                "peak_rss_bytes": "", "p99_ms": "", "latencies_ms": "", "status": f"error:{type(exc).__name__}:{exc}"}
    finally:
        for proc in reversed(processes):
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try: proc.wait(timeout=2)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()


def percentile(values: list[float], q: float) -> float:
    values = sorted(values)
    if not values: return float("nan")
    return values[max(0, min(len(values) - 1, math.ceil(q * len(values)) - 1))]


def bootstrap_median(values: list[float], seed: int) -> tuple[float, float, float]:
    if not values: return float("nan"), float("nan"), float("nan")
    rng = random.Random(seed); med = statistics.median(values); samples = []
    for _ in range(5000): samples.append(statistics.median(rng.choice(values) for _ in values))
    return med, percentile(samples, .025), percentile(samples, .975)


def summarize(raw: list[dict[str, object]]) -> list[dict[str, object]]:
    result = []
    metrics = ("throughput_bps", "cpu_ns_per_gb", "peak_rss_bytes", "p99_ms")
    groups = sorted({(r["protocol"], r["workload"]) for r in raw})
    for protocol, workload in groups:
        ours = [float(r["throughput_bps"]) for r in raw if r["protocol"] == protocol and r["workload"] == workload and r["version"] == "ours" and r["status"] == "ok"]
        off = [float(r["throughput_bps"]) for r in raw if r["protocol"] == protocol and r["workload"] == workload and r["version"] == "official" and r["status"] == "ok"]
        row: dict[str, object] = {"protocol": protocol, "workload": workload, "status": "unmeasured"}
        if len(ours) >= 6 and len(off) >= 6:
            for metric in metrics:
                a = [float(r[metric]) for r in raw if r["protocol"] == protocol and r["workload"] == workload and r["version"] == "ours" and r["status"] == "ok"]
                b = [float(r[metric]) for r in raw if r["protocol"] == protocol and r["workload"] == workload and r["version"] == "official" and r["status"] == "ok"]
                row[metric + "_ours_median"] = statistics.median(a); row[metric + "_official_median"] = statistics.median(b)
                row[metric + "_ours_ci95"] = json.dumps(bootstrap_median(a, 1)[1:]); row[metric + "_official_ci95"] = json.dumps(bootstrap_median(b, 2)[1:])
            row["status"] = "measured"
        result.append(row)
    return result


def parent(args: argparse.Namespace) -> int:
    rows = loopback_probe(args.output)
    errors = [r for r in rows if r["status"] == "error"]
    if errors:
        print("loopback denied or unavailable, refusing to fabricate measurements", file=sys.stderr)
        return 2
    raw: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="batch8-", dir=args.output) as work:
        root = Path(work)
        for protocol in args.protocols:
            for workload in args.workloads:
                order = ["ours", "official"]
                for trial in range(1, args.rounds + 1):
                    if trial % 2 == 0: order.reverse()
                    for version in order:
                        raw.append(run_trial(version, protocol, workload, args.ours, args.official,
                                             root / f"{protocol}-{workload}-{trial}-{version}", trial, args.output))
    fields = ["version", "protocol", "workload", "trial", "bytes", "wall_ns", "throughput_bps",
              "cpu_ns", "cpu_ns_per_gb", "peak_rss_bytes", "p99_ms", "latencies_ms", "status"]
    with (args.output / "batch8-dataplane-raw.csv").open("w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields); writer.writeheader(); writer.writerows(raw)
    summary = summarize(raw)
    lines = ["| protocol | workload | ours Gbit/s | official Gbit/s | throughput vs official | CPU/GB vs official | peak RSS ours/official MiB | p99 ms ours/official | status |",
             "|---|---|---:|---:|---:|---:|---:|---:|---|"]
    for row in summary:
        if row["status"] == "measured":
            t_o, t_f = row["throughput_bps_ours_median"]/1e9, row["throughput_bps_official_median"]/1e9
            c_o, c_f = row["cpu_ns_per_gb_ours_median"], row["cpu_ns_per_gb_official_median"]
            lines.append(f"| {row['protocol']} | {row['workload']} | {t_o:.3f} | {t_f:.3f} | {(t_o/t_f-1)*100:+.1f}% | {(c_o/c_f-1)*100 if c_f else float('nan'):+.1f}% | {row['peak_rss_bytes_ours_median']/1048576:.1f}/{row['peak_rss_bytes_official_median']/1048576:.1f} | {row['p99_ms_ours_median']:.3f}/{row['p99_ms_official_median']:.3f} | measured |")
        else:
            lines.append(f"| {row['protocol']} | {row['workload']} | | | | | | | unmeasured |")
    (args.output / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    if summary:
        fields = sorted({key for row in summary for key in row})
        with (args.output / "batch8-dataplane-summary.csv").open("w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields); writer.writeheader(); writer.writerows(summary)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=("parent", "origin", "relay"), default="parent")
    parser.add_argument("--ours", type=Path, default=Path("target/release/sing-box"))
    parser.add_argument("--official", type=Path, required=False,
                        default=Path("official-singbox/sing-box"))
    parser.add_argument("--output", type=Path, default=Path("."))
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--protocols", nargs="+", default=list(DEFAULT_PROTOCOLS))
    parser.add_argument("--workloads", nargs="+", default=list(DEFAULT_WORKLOADS))
    parser.add_argument("--tcp-port", type=int, default=0); parser.add_argument("--udp-port", type=int, default=0)
    parser.add_argument("--bind", default=HOST)
    parser.add_argument("--target-tcp", type=int, default=0); parser.add_argument("--target-udp", type=int, default=0)
    args = parser.parse_args()
    if args.role == "origin":
        threading.Thread(target=origin_udp, args=(args.udp_port, args.bind), daemon=True).start(); origin_tcp(args.tcp_port, args.bind); return 0
    if args.role == "relay": relay_server(args.tcp_port, args.udp_port, args.target_tcp, args.target_udp); return 0
    args.output.mkdir(parents=True, exist_ok=True); return parent(args)


if __name__ == "__main__":
    raise SystemExit(main())
