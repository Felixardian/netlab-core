#!/usr/bin/env python3
"""Tor real bootstrap check: mixed inbound -> tor outbound
(Arti) -> example.com:80 HTTP. CI network permitting; run
from the interop workflow dispatch/schedule job only.
Exit non-zero on failure (never silently skipped there)."""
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
            deadline = time.time() + 15
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port),
                                                  timeout=1):
                        break
                except OSError:
                    if time.time() > deadline:
                        raise RuntimeError("mixed inbound did not listen")
                    time.sleep(0.2)
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=args.timeout) as sock:
                sock.settimeout(args.timeout)
                sock.sendall(b"\x05\x01\x00")
                assert sock.recv(2) == b"\x05\x00"
                host = b"example.com"
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)])
                             + host + (80).to_bytes(2, "big"))
                reply = sock.recv(10)
                # domain reply may be longer; only code matters
                if len(reply) < 2 or reply[1] != 0:
                    raise RuntimeError(f"socks reply {reply!r}")
                # drain any remaining reply bytes (bound addr)
                sock.settimeout(2)
                try:
                    extra = sock.recv(300)
                    # If this was already HTTP data it starts
                    # with HTTP; bound-addr bytes do not.
                    buffered = extra if extra.startswith(b"HTTP") else b""
                except socket.timeout:
                    buffered = b""
                sock.settimeout(args.timeout)
                sock.sendall(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
                data = buffered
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
