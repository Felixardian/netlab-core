#!/usr/bin/env python3
"""Bidirectional interop matrix: sing-box-rust vs official sing-box.

For each protocol, two directions:
  rust_to_go: Rust client outbound -> official server inbound
  go_to_rust: official client outbound -> Rust server inbound
Traffic goes SOCKS5 (client mixed inbound) -> protocol -> direct
-> local TCP echo. Payload check: small packet + 256 KiB random
payload SHA256 round-trip.

Usage:
  run_matrix.py --rust-bin PATH --official-bin PATH --out-dir DIR
                [--only proto,...] [--timeout SECONDS]
Exit code is non-zero when any expected-pass case fails.
Skips are only for protocols not in this round's matrix design;
failures are never converted to skips.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "interop-password"
# ss2022 2022-blake3-aes-128-gcm needs a 16-byte base64 key.
SS2022_PASSWORD = base64.b64encode(b"0123456789abcdef").decode()
SS2022_PASSWORD_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # 32-byte key


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class TcpEchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn):
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)


class UdpEchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65536)
            except OSError:
                return
            self.sock.sendto(data, addr)


class TlsHandshakeServer(threading.Thread):
    """Real TLS endpoint for shadowtls/reality handshake
    forwarding (official servers steal/forward the handshake
    to a real TLS site; local self-signed is enough)."""

    def __init__(self, cert, key):
        super().__init__(daemon=True)
        import ssl
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.options |= ssl.OP_NO_TICKET
        self.ctx.set_alpn_protocols(["h2", "http/1.1"])
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                while tls.recv(65536):
                    pass
        except (OSError, Exception):  # noqa: BLE001
            pass


# Set per-case by run_case for shadowtls/reality.
TLS_HANDSHAKE_PORT = None


def wait_port(port, timeout=10.0, udp=False, log_path=None, proc=None):
    """TCP: probe-connect (note: this can pollute handshake-style
    inbounds such as shadowtls; this matrix has none). UDP: no
    probe possible; poll the process log for the started line
    (both binaries log it only after binding) instead of a fixed
    sleep, which raced slow starts."""
    if udp:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc is not None and proc.poll() is not None:
                return False
            try:
                if b"sing-box started" in log_path.read_bytes():
                    return True
            except OSError:
                pass
            time.sleep(0.05)
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def make_cert(out_dir):
    cert = out_dir / "cert.pem"
    key = out_dir / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "2", "-nodes", "-subj", "/CN=local.test",
            "-addext", "subjectAltName=DNS:local.test",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        check=True, capture_output=True,
    )
    return str(cert), str(key)


def tls_server(cert, key, alpn=None):
    tls = {"enabled": True, "certificate_path": cert, "key_path": key}
    if alpn:
        tls["alpn"] = alpn
    return tls


def tls_client(alpn=None):
    tls = {"enabled": True, "server_name": "local.test", "insecure": True}
    if alpn:
        tls["alpn"] = alpn
    return tls


def build_pair_configs(proto, server_port, client_port, cert, key):
    """Return (server_config, client_config, udp_server)."""
    listen = {"listen": "127.0.0.1", "listen_port": server_port}
    server_addr = {"server": "127.0.0.1", "server_port": server_port}
    udp = proto in ("hysteria", "hysteria-xplus", "hysteria2", "hysteria2-disable-sni", "tuic", "hysteria2-salamander", "hysteria2-gecko", "vless-quic")
    if proto == "ss2022":
        inbound = {"type": "shadowsocks", "tag": "in", **listen,
                   "method": "2022-blake3-aes-128-gcm",
                   "password": SS2022_PASSWORD}
        outbound = {"type": "shadowsocks", "tag": "proxy", **server_addr,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": SS2022_PASSWORD}
    elif proto.startswith("ss-mux-"):
        # Multiplex (common/mux): outbound multiplex protocol /
        # padding against inbound multiplex enabled.
        variant = proto[len("ss-mux-"):]
        mux_out = {"enabled": True}
        mux_in = {"enabled": True}
        if variant == "padding":
            mux_out["padding"] = True
            mux_in["padding"] = True
        else:
            mux_out["protocol"] = variant
        inbound = {"type": "shadowsocks", "tag": "in", **listen,
                   "method": "aes-128-gcm", "password": PASSWORD,
                   "multiplex": mux_in}
        outbound = {"type": "shadowsocks", "tag": "proxy", **server_addr,
                    "method": "aes-128-gcm", "password": PASSWORD,
                    "multiplex": mux_out}
    elif proto == "trojan":
        inbound = {"type": "trojan", "tag": "in", **listen,
                   "users": [{"name": "u", "password": PASSWORD}],
                   "tls": tls_server(cert, key)}
        outbound = {"type": "trojan", "tag": "proxy", **server_addr,
                    "password": PASSWORD, "tls": tls_client()}
    elif proto == "vmess":
        inbound = {"type": "vmess", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID, "alterId": 0}]}
        outbound = {"type": "vmess", "tag": "proxy", **server_addr,
                    "uuid": UUID, "security": "auto", "alter_id": 0}
    elif proto == "vless":
        inbound = {"type": "vless", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID}]}
        outbound = {"type": "vless", "tag": "proxy", **server_addr,
                    "uuid": UUID}
    elif proto == "vless-vision":
        inbound = {"type": "vless", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID,
                              "flow": "xtls-rprx-vision"}],
                   "tls": tls_server(cert, key)}
        outbound = {"type": "vless", "tag": "proxy", **server_addr,
                    "uuid": UUID, "flow": "xtls-rprx-vision",
                    "tls": tls_client()}
    elif proto in ("hysteria", "hysteria-xplus"):
        obfs = PASSWORD if proto == "hysteria-xplus" else ""
        inbound = {"type": "hysteria", "tag": "in", **listen,
                   "up_mbps": 100, "down_mbps": 100, "obfs": obfs,
                   "users": [{"name": "u", "auth_str": PASSWORD}],
                   "tls": tls_server(cert, key, ["hysteria"])}
        outbound = {"type": "hysteria", "tag": "proxy", **server_addr,
                    "up_mbps": 100, "down_mbps": 100, "obfs": obfs,
                    "auth_str": PASSWORD,
                    "tls": tls_client(["hysteria"])}
    elif proto in ("hysteria2", "hysteria2-disable-sni"):
        # X6: disable_sni omits SNI over QUIC (official
        # common/tls/std_client.go); matrix cert is self-signed so
        # insecure stays on, verify-name path is unit-covered.
        client_tls = tls_client(["h3"])
        if proto == "hysteria2-disable-sni":
            client_tls["disable_sni"] = True
        inbound = {"type": "hysteria2", "tag": "in", **listen,
                   "users": [{"name": "u", "password": PASSWORD}],
                   "tls": tls_server(cert, key, ["h3"])}
        outbound = {"type": "hysteria2", "tag": "proxy", **server_addr,
                    "password": PASSWORD, "tls": client_tls}
    elif proto == "tuic":
        inbound = {"type": "tuic", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID, "password": PASSWORD}],
                   "congestion_control": "bbr",
                   "tls": tls_server(cert, key, ["h3"])}
        outbound = {"type": "tuic", "tag": "proxy", **server_addr,
                    "uuid": UUID, "password": PASSWORD,
                    "congestion_control": "bbr",
                    "tls": tls_client(["h3"])}
    elif proto == "anytls":
        inbound = {"type": "anytls", "tag": "in", **listen,
                   "users": [{"name": "u", "password": PASSWORD}],
                   "tls": tls_server(cert, key)}
        outbound = {"type": "anytls", "tag": "proxy", **server_addr,
                    "password": PASSWORD, "tls": tls_client()}
    elif (proto.startswith("ss-") and proto != "ss-uot") or proto.startswith("ss2022-"):
        method = {
            "ss-aes128": ("aes-128-gcm", PASSWORD),
            "ss-aes256": ("aes-256-gcm", PASSWORD),
            "ss-chacha": ("chacha20-ietf-poly1305", PASSWORD),
            "ss2022-aes256": ("2022-blake3-aes-256-gcm", SS2022_PASSWORD_32),
            "ss2022-chacha": ("2022-blake3-chacha20-poly1305", SS2022_PASSWORD_32),
        }[proto]
        inbound = {"type": "shadowsocks", "tag": "in", **listen,
                   "method": method[0], "password": method[1]}
        outbound = {"type": "shadowsocks", "tag": "proxy", **server_addr,
                    "method": method[0], "password": method[1]}
    elif proto == "socks":
        inbound = {"type": "socks", "tag": "in", **listen,
                   "users": [{"username": "u", "password": PASSWORD}]}
        outbound = {"type": "socks", "tag": "proxy", **server_addr,
                    "version": "5", "username": "u", "password": PASSWORD}
    elif proto == "http":
        inbound = {"type": "http", "tag": "in", **listen,
                   "users": [{"username": "u", "password": PASSWORD}]}
        outbound = {"type": "http", "tag": "proxy", **server_addr,
                    "username": "u", "password": PASSWORD}
    elif proto in ("vless-ws", "vmess-ws", "trojan-ws"):
        transport = {"type": "ws", "path": "/ws"}
        if proto == "vless-ws":
            inbound = {"type": "vless", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID}],
                       "transport": transport}
            outbound = {"type": "vless", "tag": "proxy", **server_addr,
                        "uuid": UUID, "transport": transport}
        elif proto == "vmess-ws":
            inbound = {"type": "vmess", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID, "alterId": 0}],
                       "transport": transport}
            outbound = {"type": "vmess", "tag": "proxy", **server_addr,
                        "uuid": UUID, "security": "auto", "alter_id": 0,
                        "transport": transport}
        else:
            inbound = {"type": "trojan", "tag": "in", **listen,
                       "users": [{"name": "u", "password": PASSWORD}],
                       "tls": tls_server(cert, key),
                       "transport": transport}
            outbound = {"type": "trojan", "tag": "proxy", **server_addr,
                        "password": PASSWORD, "tls": tls_client(),
                        "transport": transport}
    elif proto in ("hysteria2-salamander", "hysteria2-gecko"):
        obfs_type = "gecko" if proto == "hysteria2-gecko" else "salamander"
        obfs = {"type": obfs_type, "password": PASSWORD}
        inbound = {"type": "hysteria2", "tag": "in", **listen,
                   "users": [{"name": "u", "password": PASSWORD}],
                   "obfs": obfs, "tls": tls_server(cert, key, ["h3"])}
        outbound = {"type": "hysteria2", "tag": "proxy", **server_addr,
                    "password": PASSWORD, "obfs": obfs,
                    "tls": tls_client(["h3"])}
    elif proto == "naive":
        # Naive TLS forbids insecure; pin the self-signed cert.
        cert_lines = Path(cert).read_text().splitlines()
        inbound = {"type": "naive", "tag": "in", **listen,
                   "users": [{"username": "u", "password": PASSWORD}],
                   "tls": tls_server(cert, key)}
        outbound = {"type": "naive", "tag": "proxy", **server_addr,
                    "username": "u", "password": PASSWORD,
                    "tls": {"enabled": True, "server_name": "local.test",
                            "certificate": cert_lines}}
    elif proto in ("vless-grpc", "vmess-grpc", "trojan-grpc"):
        transport = {"type": "grpc", "service_name": "GunService"}
        if proto == "trojan-grpc":
            inbound = {"type": "trojan", "tag": "in", **listen,
                       "users": [{"name": "u", "password": PASSWORD}],
                       "tls": tls_server(cert, key, ["h2"]),
                       "transport": transport}
            outbound = {"type": "trojan", "tag": "proxy", **server_addr,
                        "password": PASSWORD, "tls": tls_client(["h2"]),
                        "transport": transport}
        elif proto == "vmess-grpc":
            inbound = {"type": "vmess", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID, "alterId": 0}],
                       "tls": tls_server(cert, key, ["h2"]),
                       "transport": transport}
            outbound = {"type": "vmess", "tag": "proxy", **server_addr,
                        "uuid": UUID, "security": "auto", "alter_id": 0,
                        "tls": tls_client(["h2"]),
                        "transport": transport}
        else:
            inbound = {"type": "vless", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID}],
                       "tls": tls_server(cert, key, ["h2"]),
                       "transport": transport}
            outbound = {"type": "vless", "tag": "proxy", **server_addr,
                        "uuid": UUID, "tls": tls_client(["h2"]),
                        "transport": transport}
    elif proto in ("vless-httpupgrade", "vmess-httpupgrade"):
        transport = {"type": "httpupgrade", "path": "/upgrade"}
        if proto == "vmess-httpupgrade":
            inbound = {"type": "vmess", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID, "alterId": 0}],
                       "transport": transport}
            outbound = {"type": "vmess", "tag": "proxy", **server_addr,
                        "uuid": UUID, "security": "auto", "alter_id": 0,
                        "transport": transport}
        else:
            inbound = {"type": "vless", "tag": "in", **listen,
                       "users": [{"name": "u", "uuid": UUID}],
                       "transport": transport}
            outbound = {"type": "vless", "tag": "proxy", **server_addr,
                        "uuid": UUID, "transport": transport}
    elif proto == "ss-uot":
        # UDP-over-TCP v2 (sing shadowsocks uot): TCP echo plus
        # SOCKS5 UDP roundtrip through the same outbound.
        inbound = {"type": "shadowsocks", "tag": "in", **listen,
                   "method": "aes-128-gcm", "password": PASSWORD}
        outbound = {"type": "shadowsocks", "tag": "proxy", **server_addr,
                    "method": "aes-128-gcm", "password": PASSWORD,
                    "udp_over_tcp": {"enabled": True, "version": 2}}
    elif proto == "vless-http":
        transport = {"type": "http", "path": "/http"}
        inbound = {"type": "vless", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID}],
                   "tls": tls_server(cert, key, ["h2"]),
                   "transport": transport}
        outbound = {"type": "vless", "tag": "proxy", **server_addr,
                    "uuid": UUID, "tls": tls_client(["h2"]),
                    "transport": transport}
    elif proto == "vless-quic":
        transport = {"type": "quic"}
        inbound = {"type": "vless", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID}],
                   "tls": tls_server(cert, key, ["h3"]),
                   "transport": transport}
        outbound = {"type": "vless", "tag": "proxy", **server_addr,
                    "uuid": UUID, "tls": tls_client(["h3"]),
                    "transport": transport}
    elif proto == "shadowtls":
        # ss2022 inner protocol via detour (official
        # test/shadowtls_test.go topology).
        inbound = {"type": "shadowtls", "tag": "in", **listen,
                   "version": 3,
                   "users": [{"name": "u", "password": PASSWORD}],
                   "handshake": {"server": "127.0.0.1",
                                 "server_port": TLS_HANDSHAKE_PORT},
                   "detour": "ss-in"}
        outbound = {"type": "shadowsocks", "tag": "proxy",
                    "server": "127.0.0.1", "server_port": server_port,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": SS2022_PASSWORD,
                    "detour": "shadowtls-out"}
    elif proto == "vless-reality":
        inbound = {"type": "vless", "tag": "in", **listen,
                   "users": [{"name": "u", "uuid": UUID,
                              "flow": "xtls-rprx-vision"}],
                   "tls": {"enabled": True,
                           "server_name": "google.com",
                           "reality": {
                               "enabled": True,
                               "handshake": {
                                   "server": "google.com",
                                   "server_port": 443},
                               "private_key":
                                   "uKKhI5gnCXes64sf4iTwcGz4w-Au_i2gZgKZ3OBl0kM",
                               "short_id": ["0123456789abcdef"]}}}
        outbound = {"type": "vless", "tag": "proxy", **server_addr,
                    "uuid": UUID, "flow": "xtls-rprx-vision",
                    "tls": {"enabled": True,
                            "server_name": "google.com",
                            "utls": {"enabled": True,
                                     "fingerprint": "chrome"},
                            "reality": {
                                "enabled": True,
                                "public_key":
                                    "uiDsDkIZKQSCxtHZIAr3hVPhWmmKvtUkVUM_N7ns20E",
                                "short_id": "0123456789abcdef"}}}
    elif proto == "wireguard":
        # Endpoint pair; full configs returned directly.
        server = {
            "log": {"level": "info"},
            "endpoints": [{
                "type": "wireguard", "tag": "wg-in",
                "listen_port": server_port,
                "mtu": 1280,
                "address": ["10.0.0.1/24"],
                "private_key":
                    "gMLpgZdSpAqoulGlwMBr6wIW6vYZTQU8rsxsjWylmGA=",
                "peers": [{
                    "public_key":
                        "/UFf+gAq5rf19RiJVI05gKqqPw9lMNsMtHYKPFH6u0M=",
                    "allowed_ips": ["10.0.0.2/32"]}]}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
        }
        client = {
            "log": {"level": "info"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in",
                          "listen": "127.0.0.1",
                          "listen_port": client_port,
                          "udp_timeout": "2s"}],
            "endpoints": [{
                "type": "wireguard", "tag": "proxy",
                "mtu": 1280,
                "address": ["10.0.0.2/24"],
                "private_key":
                    "wD1iJb2Qr36PDoiYncE9d7ZFP2oLfbUiOfY+FeaBaXU=",
                "peers": [{
                    "address": "127.0.0.1", "port": server_port,
                    "public_key":
                        "MB6DQdkNOeq+S79NLEyqCRwiYDmoyiB2j3YytbrkASI=",
                    "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "proxy"},
        }
        return server, client, True
    elif proto in ("snell", "snell-raw", "snell-shaped"):
        # v6 mode is a wire-format choice with no negotiation:
        # both ends must match (official default is shaped).
        mode = {"snell": "unshaped", "snell-raw": "unsafe-raw",
                "snell-shaped": "default"}[proto]
        inbound = {"type": "snell", "tag": "in", **listen,
                   "version": 6, "psk": "snell-psk-123456",
                   "mode": mode}
        outbound = {"type": "snell", "tag": "proxy", **server_addr,
                    "version": 6, "psk": "snell-psk-123456",
                    "mode": mode}
    else:
        raise ValueError(proto)
    server = {
        "log": {"level": "info"},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }
    client = {
        "log": {"level": "info"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": client_port,
                      "udp_timeout": "2s"}],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }
    if proto == "shadowtls":
        server["inbounds"].append({
            "type": "shadowsocks", "tag": "ss-in",
            "method": "2022-blake3-aes-128-gcm",
            "password": SS2022_PASSWORD})
        client["outbounds"].append({
            "type": "shadowtls", "tag": "shadowtls-out",
            "server": "127.0.0.1", "server_port": server_port,
            "version": 3, "password": PASSWORD,
            "tls": {"enabled": True, "server_name": "local.test",
                    "insecure": True}})
    return server, client, udp


def socks5_roundtrip(client_port, echo_port, payload, timeout,
                      echo_host="127.0.0.1"):
    with socket.create_connection(("127.0.0.1", client_port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = sock.recv(2)
        if greeting != b"\x05\x00":
            raise IOError(f"socks greeting {greeting!r}")
        request = b"\x05\x01\x00\x01" + socket.inet_aton(echo_host) \
            + echo_port.to_bytes(2, "big")
        sock.sendall(request)
        reply = b""
        while len(reply) < 10:
            chunk = sock.recv(10 - len(reply))
            if not chunk:
                raise IOError("socks reply closed")
            reply += chunk
        if reply[1] != 0:
            raise IOError(f"socks connect reply code {reply[1]}")
        sock.sendall(payload)
        received = b""
        while len(received) < len(payload):
            chunk = sock.recv(min(65536, len(payload) - len(received)))
            if not chunk:
                raise IOError(
                    f"echo closed at {len(received)}/{len(payload)} bytes")
            received += chunk
        return received


def socks5_udp_roundtrip(client_port, echo_port, payload, timeout):
    with socket.create_connection(("127.0.0.1", client_port),
                                  timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise IOError("socks greeting")
        # UDP ASSOCIATE 0.0.0.0:0
        sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = b""
        while len(reply) < 10:
            chunk = sock.recv(10 - len(reply))
            if not chunk:
                raise IOError("socks udp reply closed")
            reply += chunk
        if reply[1] != 0:
            raise IOError(f"socks udp associate reply code {reply[1]}")
        bind_ip = socket.inet_ntoa(reply[4:8])
        bind_port = int.from_bytes(reply[8:10], "big")
        if bind_ip == "0.0.0.0":
            bind_ip = "127.0.0.1"
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        packet = (b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                  + echo_port.to_bytes(2, "big") + payload)
        udp.sendto(packet, (bind_ip, bind_port))
        data, _ = udp.recvfrom(65536)
        udp.close()
        if len(data) < 10 or data[3] != 1:
            raise IOError(f"socks udp reply header {data[:10]!r}")
        return data[10:]


def check_connections_drained(clash_port, timeout=6.0):
    """Poll clash_api /connections until empty; return a
    description of leaked connections or None."""
    import urllib.request
    deadline = time.time() + timeout
    last = "no response"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{clash_port}/connections",
                    timeout=2) as resp:
                data = json.loads(resp.read())
            conns = data.get("connections") or []
            if not conns:
                return None
            last = f"{len(conns)} connection(s) still open"
        except Exception as error:  # noqa: BLE001
            last = f"clash_api unreachable: {error}"
        time.sleep(0.3)
    return last


def run_case(proto, direction, rust_bin, official_bin, out_dir, echo, timeout):
    if (proto, direction) in SKIP_DIRECTIONS:
        return "skip", SKIP_DIRECTIONS[(proto, direction)]
    case_dir = out_dir / f"{proto}__{direction}"
    case_dir.mkdir(parents=True, exist_ok=True)
    cert, key = make_cert(case_dir)
    global TLS_HANDSHAKE_PORT
    if proto in ("shadowtls", "vless-reality"):
        tls_server_thread = TlsHandshakeServer(cert, key)
        tls_server_thread.start()
        TLS_HANDSHAKE_PORT = tls_server_thread.port
    server_port, client_port = free_port(), free_port()
    server_cfg, client_cfg, udp = build_pair_configs(
        proto, server_port, client_port, cert, key)
    # goleak equivalent: clash_api /connections must drain to
    # empty after the roundtrips close (connection/task leak
    # check; official test/ uses goleak on goroutines).
    clash_port = free_port()
    client_cfg["experimental"] = {
        "clash_api": {"external_controller": f"127.0.0.1:{clash_port}"}}
    (case_dir / "server.json").write_text(json.dumps(server_cfg, indent=2))
    (case_dir / "client.json").write_text(json.dumps(client_cfg, indent=2))
    if direction == "rust_to_go":
        server_bin, client_bin = official_bin, rust_bin
    else:
        server_bin, client_bin = rust_bin, official_bin
    procs = []
    try:
        for name, binary, cfg in (
            ("server", server_bin, "server.json"),
            ("client", client_bin, "client.json"),
        ):
            log = open(case_dir / f"{name}.log", "wb")
            env = dict(os.environ)
            if proto == "wireguard":
                env["SINGBOX_WG_DEBUG"] = "1"
            proc = subprocess.Popen(
                [binary, "run", "-c", str(case_dir / cfg)],
                stdout=log, stderr=subprocess.STDOUT, env=env,
            )
            procs.append(proc)
            port = server_port if name == "server" else client_port
            no_probe = udp or proto in ("shadowtls", "vless-reality")
            if not wait_port(port, udp=(no_probe and name == "server"),
                             log_path=case_dir / f"{name}.log",
                             proc=proc):
                return "fail", f"{name} did not listen on {port}"
            if proc.poll() is not None:
                return "fail", f"{name} exited early rc={proc.returncode}"
        small = b"interop-ping"
        # WireGuard: destination is the server tunnel address;
        # official endpoint rewrites its own address to loopback
        # (protocol/wireguard/endpoint.go NewConnectionEx), and
        # a loopback inner destination never leaves the client
        # userspace stack.
        echo_host = "10.0.0.1" if proto == "wireguard" else "127.0.0.1"
        got = socks5_roundtrip(client_port, echo.port, small, timeout,
                               echo_host)
        if got != small:
            return "fail", "small payload mismatch"
        payload = secrets.token_bytes(256 * 1024)
        got = socks5_roundtrip(client_port, echo.port, payload, timeout,
                               echo_host)
        if hashlib.sha256(got).digest() != hashlib.sha256(payload).digest():
            return "fail", "256KiB payload sha256 mismatch"
        if proto.startswith("ss-mux-") or proto == "ss-uot":
            # UDP-over-mux through the same session.
            udp_echo = UdpEchoServer()
            udp_echo.start()
            got = socks5_udp_roundtrip(client_port, udp_echo.port,
                                       b"mux-udp-ping", timeout)
            if got != b"mux-udp-ping":
                return "fail", "mux udp payload mismatch"
        leak = check_connections_drained(clash_port)
        if leak:
            return "fail", f"connection leak: {leak}"
        return "pass", ""
    except Exception as error:  # noqa: BLE001 - reported in summary
        return "fail", f"{type(error).__name__}: {error}"
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


PROTOCOLS = [
    "ss2022", "ss-aes128", "ss-aes256", "ss-chacha",
    "ss2022-aes256", "ss2022-chacha",
    "trojan", "vmess", "vless", "vless-vision",
    "vless-ws", "vmess-ws", "trojan-ws",
    "hysteria", "hysteria-xplus",
    "hysteria2", "hysteria2-disable-sni", "hysteria2-salamander", "hysteria2-gecko", "tuic", "anytls",
    "socks", "http", "naive", "snell", "snell-raw", "snell-shaped",
    "vless-grpc", "vmess-grpc", "trojan-grpc",
    "vless-httpupgrade", "vmess-httpupgrade", "ss-uot",
    "vless-http", "vless-quic", "shadowtls", "vless-reality", "wireguard",
    "ss-mux-h2mux", "ss-mux-smux", "ss-mux-yamux", "ss-mux-padding",
]

# Directions that cannot pass by design (explicit, with reason;
# never used to hide a failure that should pass).
SKIP_DIRECTIONS = {
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--official-bin", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--only", default="")
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    protocols = PROTOCOLS
    if args.only:
        protocols = [p.strip() for p in args.only.split(",") if p.strip()]
    echo = TcpEchoServer()
    echo.start()
    results = []
    for proto in protocols:
        for direction in ("rust_to_go", "go_to_rust"):
            status, reason = run_case(
                proto, direction, args.rust_bin, args.official_bin,
                out_dir, echo, args.timeout)
            results.append((proto, direction, status, reason))
            print(f"{proto:14s} {direction:12s} {status:5s} {reason}",
                  flush=True)
    failed = [r for r in results if r[2] == "fail"]
    summary = {
        "results": [
            {"protocol": p, "direction": d, "status": s, "reason": r}
            for p, d, s, r in results
        ],
        "passed": sum(1 for r in results if r[2] == "pass"),
        "failed": len(failed),
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    print(f"passed {summary['passed']}/{len(results)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
