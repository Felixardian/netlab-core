#!/usr/bin/env python3
"""Shared helpers for the real-server interop scripts
(real_ikev2_strongswan.py, real_openconnect_ocserv.py,
real_xray_vless_decryption.py, real_shadowtls_tls12.py).

Unlike run_matrix.py (official sing-box binary as peer), these
scripts run a real third-party server (strongSwan charon,
ocserv, Xray-core, openssl s_server) and drive the Rust binary
against it. Every check raises Failure on mismatch: a case is
never silently skipped. Missing server binaries, unexpected
server versions and missing privileges are hard failures with
an explicit message, so a green CI run cannot hide a case that
did not actually run.
"""
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def log(message):
    print(f"[real-interop] {message}", flush=True)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(cmd, timeout=60, check=True, input_text=None, env=None):
    """Run a command to completion; Failure carries output tail."""
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        input=input_text, env=env)
    if check and proc.returncode != 0:
        raise Failure(
            f"command failed rc={proc.returncode}: {' '.join(cmd)}\n"
            f"stdout tail:\n{proc.stdout[-2000:]}\n"
            f"stderr tail:\n{proc.stderr[-2000:]}")
    return proc


def sudo(cmd, timeout=60, check=True, input_text=None):
    return run(["sudo", "-n", *cmd], timeout=timeout, check=check,
               input_text=input_text)


def require_tool(name, hint):
    path = None
    for directory in os.environ.get("PATH", "").split(":"):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            path = candidate
            break
    require(path is not None,
            f"required tool {name!r} not found in PATH ({hint}); "
            "refusing to skip this interop case")
    return str(path)


def require_version(tool, version_output, expected_prefixes, what):
    """Pin server versions: an unexpected version is a hard
    failure, not a silent pass against a different server."""
    for prefix in expected_prefixes:
        if prefix in version_output:
            log(f"{what} version ok: {version_output.strip().splitlines()[0]}")
            return
    raise Failure(
        f"{what} version mismatch: expected one of "
        f"{expected_prefixes} in {tool} output, got: "
        f"{version_output.strip()[:300]!r}. Update the pin in "
        "interop.yaml/the script deliberately, do not skip.")


class Proc:
    """Background process with log file capture."""

    def __init__(self, name, cmd, log_path, env=None, cwd=None):
        self.name = name
        self.log_path = Path(log_path)
        self._log_file = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            cmd, stdout=self._log_file, stderr=subprocess.STDOUT,
            env=env, cwd=cwd)
        log(f"started {name}: {' '.join(cmd)} (pid {self.proc.pid})")

    def poll(self):
        return self.proc.poll()

    def log_text(self):
        self._log_file.flush()
        try:
            return self.log_path.read_text(errors="replace")
        except FileNotFoundError:
            return ""

    def wait_log(self, pattern, timeout, what=None):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if pattern in self.log_text():
                return True
            if self.proc.poll() is not None:
                break
            time.sleep(0.2)
        raise Failure(
            f"{what or self.name}: pattern {pattern!r} not seen "
            f"within {timeout}s (rc={self.proc.poll()}); log tail:\n"
            f"{self.log_text()[-3000:]}")

    def stop(self, timeout=15):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self._log_file.close()
        return self.proc.returncode


def wait_tcp(port, timeout=20, proc=None, what="tcp listener"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise Failure(
                f"{what}: process exited rc={proc.poll()} before "
                f"listening on {port}; log tail:\n"
                f"{proc.log_text()[-3000:]}")
        try:
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise Failure(f"{what}: nothing listening on 127.0.0.1:{port} "
                  f"within {timeout}s")


class EchoServers:
    """TCP+UDP echo on one port. Replies are prefixed with
    b"src=<peer-ip>\\n" so VPN cases can assert the tunnel
    source address the server assigned (address allocation),
    not just payload integrity."""

    def __init__(self, bind="0.0.0.0"):
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((bind, 0))
        self.tcp.listen(64)
        self.port = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((bind, self.port))
        self._stop = threading.Event()
        threading.Thread(target=self._tcp_loop, daemon=True).start()
        threading.Thread(target=self._udp_loop, daemon=True).start()

    def _tcp_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._tcp_conn,
                             args=(conn, addr), daemon=True).start()

    def _tcp_conn(self, conn, addr):
        try:
            conn.sendall(f"src={addr[0]}\n".encode())
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def _udp_loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self.udp.recvfrom(65536)
            except OSError:
                return
            self.udp.sendto(f"src={addr[0]}\n".encode() + data, addr)

    def close(self):
        self._stop.set()
        self.tcp.close()
        self.udp.close()


def _recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(min(65536, count - len(data)))
        if not chunk:
            raise Failure(
                f"echo closed at {len(data)}/{count} bytes")
        data += chunk
    return data


def _recv_line(sock):
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise Failure("echo closed before src line")
        data += chunk
        if len(data) > 128:
            raise Failure(f"echo src line too long: {data!r}")
    return data.decode().strip()


def socks5_tcp_echo(client_port, echo_host, echo_port, payload,
                    timeout=30):
    """SOCKS5 CONNECT through the client mixed inbound; returns
    (src_ip, payload) with payload verified byte-exact."""
    with socket.create_connection(("127.0.0.1", client_port),
                                  timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        require(sock.recv(2) == b"\x05\x00", "socks greeting failed")
        sock.sendall(b"\x05\x01\x00\x01"
                     + socket.inet_aton(echo_host)
                     + echo_port.to_bytes(2, "big"))
        reply = _recv_exact(sock, 10)
        require(reply[1] == 0,
                f"socks connect reply code {reply[1]} "
                f"(target {echo_host}:{echo_port})")
        src_line = _recv_line(sock)
        require(src_line.startswith("src="),
                f"unexpected echo banner {src_line!r}")
        sock.sendall(payload)
        got = _recv_exact(sock, len(payload))
        require(got == payload,
                f"echo payload mismatch: {len(got)} bytes, "
                f"sha256 {hashlib.sha256(got).hexdigest()} != "
                f"{hashlib.sha256(payload).hexdigest()}")
        return src_line[4:], got


def socks5_udp_echo(client_port, echo_host, echo_port, payload,
                    timeout=30):
    with socket.create_connection(("127.0.0.1", client_port),
                                  timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        require(sock.recv(2) == b"\x05\x00", "socks greeting failed")
        sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = _recv_exact(sock, 10)
        require(reply[1] == 0,
                f"socks udp associate reply code {reply[1]}")
        bind_ip = socket.inet_ntoa(reply[4:8])
        bind_port = int.from_bytes(reply[8:10], "big")
        if bind_ip == "0.0.0.0":
            bind_ip = "127.0.0.1"
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        try:
            packet = (b"\x00\x00\x00\x01"
                      + socket.inet_aton(echo_host)
                      + echo_port.to_bytes(2, "big") + payload)
            udp.sendto(packet, (bind_ip, bind_port))
            data, _ = udp.recvfrom(65536)
        finally:
            udp.close()
        require(len(data) > 10 and data[3] == 1,
                f"socks udp reply header {data[:10]!r}")
        body = data[10:]
        src_line, _, got = body.partition(b"\n")
        require(src_line.startswith(b"src="),
                f"unexpected udp echo banner {src_line!r}")
        require(got == payload,
                f"udp echo payload mismatch: {got!r} != {payload!r}")
        return src_line[4:].decode(), got


def check_tunnel_src(src_ip, network, what):
    require(ipaddress.ip_address(src_ip)
            in ipaddress.ip_network(network),
            f"{what}: echo source {src_ip} not in assigned "
            f"pool {network} (address allocation / tunnel "
            "routing broken)")
    log(f"{what}: tunnel source {src_ip} in {network} ok")


def large_payload():
    return secrets.token_bytes(256 * 1024)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2))
    return path


def endpoint_client_config(mixed_port, endpoint):
    """mixed inbound -> selector -> endpoint (same topology as
    crates/box/tests/endpoint.rs real-chain tests)."""
    return {
        "log": {"level": "info"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1",
                      "listen_port": mixed_port}],
        "endpoints": [endpoint],
        "outbounds": [
            {"type": "selector", "tag": "proxy",
             "outbounds": [endpoint["tag"]]},
            {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


def start_rust_client(rust_bin, config, work_dir, name):
    cfg = write_json(Path(work_dir) / f"{name}.json", config)
    proc = Proc(name, [rust_bin, "run", "-c", str(cfg)],
                Path(work_dir) / f"{name}.log")
    mixed_port = config["inbounds"][0]["listen_port"]
    wait_tcp(mixed_port, timeout=30, proc=proc,
             what=f"{name} mixed inbound")
    return proc


def make_pki(work_dir):
    """ECDSA P-256 CA + server (vpn.example.com, localhost) +
    client (client.example.com) certificates via openssl.
    Returns dict of paths. Test-only material, generated per
    run, never committed."""
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)

    def key(name):
        run(["openssl", "ecparam", "-genkey", "-name",
             "prime256v1", "-noout", "-out", str(work / name)])
        return work / name

    ca_key = key("ca-key.pem")
    run(["openssl", "req", "-x509", "-new", "-key", str(ca_key),
         "-sha256", "-days", "2", "-out", str(work / "ca.pem"),
         "-subj", "/CN=Real Interop Test CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"])

    def leaf(name, cn, san, eku):
        leaf_key = key(f"{name}-key.pem")
        csr = work / f"{name}.csr"
        ext = work / f"{name}.ext"
        ext.write_text(
            f"subjectAltName={san}\n"
            f"extendedKeyUsage={eku}\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n")
        run(["openssl", "req", "-new", "-key", str(leaf_key),
             "-out", str(csr), "-subj", f"/CN={cn}"])
        run(["openssl", "x509", "-req", "-in", str(csr),
             "-CA", str(work / "ca.pem"), "-CAkey", str(ca_key),
             "-CAcreateserial", "-sha256", "-days", "2",
             "-out", str(work / f"{name}.pem"),
             "-extfile", str(ext)])
        return work / f"{name}.pem", leaf_key

    server_cert, server_key = leaf(
        "server", "vpn.example.com",
        "DNS:vpn.example.com,DNS:localhost,IP:127.0.0.1",
        "serverAuth")
    client_cert, client_key = leaf(
        "client", "client.example.com",
        "DNS:client.example.com", "clientAuth")
    return {
        "ca": work / "ca.pem",
        "ca_key": ca_key,
        "server_cert": server_cert,
        "server_key": server_key,
        "client_cert": client_cert,
        "client_key": client_key,
    }


def setup_vpn_host_network(echo_ip="10.99.0.1"):
    """Host plumbing so decapsulated tunnel traffic reaches a
    local echo server and replies route back into the tunnel:
    echo address on lo, forwarding on, rp_filter loose. All
    sudo; failure is explicit (privileged CI job)."""
    require_tool("ip", "iproute2")
    sudo(["ip", "addr", "add", f"{echo_ip}/32", "dev", "lo"],
         check=False)  # may already exist on re-run
    addrs = run(["ip", "-o", "addr", "show", "dev", "lo"]).stdout
    require(echo_ip in addrs,
            f"could not add {echo_ip}/32 to lo:\n{addrs}")
    for key, value in (
            ("net.ipv4.ip_forward", "1"),
            ("net.ipv4.conf.all.rp_filter", "0"),
            ("net.ipv4.conf.default.rp_filter", "0"),
            ("net.ipv4.conf.lo.rp_filter", "0")):
        sudo(["sysctl", "-w", f"{key}={value}"])
    log(f"host network ready: echo at {echo_ip} on lo")


def dump_diagnostics():
    for cmd in (["ip", "addr"], ["ip", "route"],
                ["ip", "xfrm", "state"], ["ip", "xfrm", "policy"]):
        # xfrm dumps need privilege ("Operation not
        # permitted" unprivileged); sudo is passwordless in
        # the privileged real-servers job and check=False
        # keeps this best-effort elsewhere.
        proc = sudo(cmd, check=False)
        log(f"$ {' '.join(cmd)}\n{proc.stdout[-3000:]}"
            f"{proc.stderr[-500:]}")


def main_guard(fn):
    try:
        return fn()
    except Failure as error:
        print(f"[real-interop] FAIL: {error}", file=sys.stderr,
              flush=True)
        dump_diagnostics()
        return 1
