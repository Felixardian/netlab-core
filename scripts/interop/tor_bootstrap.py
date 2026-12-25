#!/usr/bin/env python3
"""Tor real bootstrap check: mixed inbound -> tor outbound
(Arti) -> example.com:80 HTTP. CI network permitting; run
from the interop workflow dispatch/schedule job only.
Exit non-zero on failure (never silently skipped there).

SOCKS5 replies are read exactly by ATYP (RFC 1928): the
bound address is 4 bytes (IPv4), a length byte + that many
bytes (domain), or 16 bytes (IPv6), each followed by a
2-byte port. No drain-and-guess: the byte after the reply
is the first HTTP byte. Readiness probing completes a
full SOCKS greeting (send greeting, read method reply)
before closing, so the inbound sees a clean close rather
than a bare-connect early EOF."""
import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def recv_exact(sock, count):
    """Read exactly count bytes or raise on early EOF."""
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise RuntimeError(
                f"unexpected EOF: wanted {count} bytes, "
                f"got {len(data)}: {data!r}")
        data += chunk
    return data


def socks_greeting(sock):
    """Full greeting exchange; raises unless no-auth is
    accepted."""
    sock.sendall(b"\x05\x01\x00")
    reply = recv_exact(sock, 2)
    if reply != b"\x05\x00":
        raise RuntimeError(f"socks greeting reply {reply!r}")


def read_socks_reply(sock):
    """Read one SOCKS5 CONNECT reply exactly by ATYP and
    return the reply code. Consumes precisely the reply
    bytes (bound address + port), nothing of the payload
    that follows."""
    head = recv_exact(sock, 4)
    ver, rep, _rsv, atyp = head
    if ver != 5:
        raise RuntimeError(f"socks reply version {ver}: {head!r}")
    if atyp == 1:  # IPv4 bound address
        recv_exact(sock, 4 + 2)
    elif atyp == 3:  # domain bound address
        length = recv_exact(sock, 1)[0]
        recv_exact(sock, length + 2)
    elif atyp == 4:  # IPv6 bound address
        recv_exact(sock, 16 + 2)
    else:
        raise RuntimeError(f"socks reply ATYP {atyp}: {head!r}")
    return rep


def probe_ready(port, deadline):
    """Wait for the mixed inbound by completing a full
    SOCKS greeting (not a bare connect)."""
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=2) as sock:
                sock.settimeout(2)
                socks_greeting(sock)
            return
        except (OSError, RuntimeError):
            if time.time() > deadline:
                raise RuntimeError("mixed inbound did not listen")
            time.sleep(0.2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()
    port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        config = {
            "log": {"level": "info"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in",
                          "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [
                {"type": "tor", "tag": "proxy",
                 "data_directory": str(Path(tmp) / "tor-data")},
                {"type": "direct", "tag": "direct"}],
            "route": {"final": "proxy"},
        }
        cfg = Path(tmp) / "config.json"
        cfg.write_text(json.dumps(config))
        proc = subprocess.Popen(
            [args.rust_bin, "run", "-c", str(cfg)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            probe_ready(port, time.time() + 15)
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=args.timeout) as sock:
                sock.settimeout(args.timeout)
                socks_greeting(sock)
                host = b"example.com"
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)])
                             + host + (80).to_bytes(2, "big"))
                rep = read_socks_reply(sock)
                if rep != 0:
                    raise RuntimeError(f"socks reply code {rep}")
                sock.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
                data = b""
                while b"</html>" not in data and len(data) < 65536:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if b"Example Domain" not in data:
                    raise RuntimeError(
                        f"unexpected response: {data[:200]!r}")
            print("tor bootstrap + example.com fetch: pass")
            return 0
        finally:
            proc.terminate()
            try:
                out, _ = proc.communicate(timeout=10)
                sys.stdout.write(out.decode(errors="replace"))
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
