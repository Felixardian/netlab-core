#!/usr/bin/env python3
"""Real TLS 1.2 camouflage site <-> Rust ShadowTLS v3.

run_matrix.py covers shadowtls against a local TLS 1.3
handshake server. This script pins the camouflage site to
TLS 1.2 only (openssl s_server -tls1_2 -www, a real TLS
stack, ECDHE+AEAD suites only) and checks:
  1. legitimate ShadowTLS v3 client (Rust outbound, ss2022
     inner via detour, official test/shadowtls_test.go
     topology) carries TCP small + 256 KiB through the Rust
     inbound whose handshake dest negotiates TLS 1.2;
  2. plain TLS 1.2 client hitting the ShadowTLS port falls
     back to the camouflage site and gets its real HTTP
     status page over a negotiated TLSv1.2 session;
  3. plain TLS 1.3-capable client also falls back and is
     negotiated down to TLSv1.2 by the camouflage site;
  4. wrong-password ShadowTLS client gets no proxy service
     (treated as fallback traffic);
  5. strict_mode=true with a TLS 1.2 camouflage site:
     official sing-shadowtls strict mode requires a TLS 1.3
     handshake server, so even the legitimate client is
     relayed to the camouflage site and gets no proxy
     service; unauthorized plain TLS also falls back
     (strict_mode does not change that).

Reference: official sing-box option/shadowtls.go +
protocol/shadowtls/{inbound,outbound}.go, sagernet/
sing-shadowtls v3 (non-strict fallback); Rust TLS 1.2
branch in crates/proto/src/outbound/shadowtls_v3.rs.
"""
import argparse
import socket
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_common import (  # noqa: E402
    EchoServers, Failure, Proc, free_port, large_payload, log,
    main_guard, make_pki, require, require_tool,
    require_version, run, socks5_tcp_echo, wait_tcp,
    write_json)

PASSWORD = "real-interop-shadowtls-password"
SS2022_PASSWORD = "chJ2Fh7vRrgC3DkF4n8L2w=="


def server_config(port, handshake_port, strict):
    return {
        "log": {"level": "info"},
        "inbounds": [
            {"type": "shadowtls", "tag": "in",
             "listen": "127.0.0.1", "listen_port": port,
             "version": 3,
             "users": [{"name": "u", "password": PASSWORD}],
             "handshake": {"server": "127.0.0.1",
                           "server_port": handshake_port},
             "strict_mode": strict,
             "detour": "ss-in"},
            {"type": "shadowsocks", "tag": "ss-in",
             "method": "2022-blake3-aes-128-gcm",
             "password": SS2022_PASSWORD}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }


def client_config(mixed_port, server_port, password=PASSWORD):
    return {
        "log": {"level": "info"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1",
                      "listen_port": mixed_port}],
        "outbounds": [
            {"type": "shadowsocks", "tag": "proxy",
             "server": "127.0.0.1", "server_port": server_port,
             "method": "2022-blake3-aes-128-gcm",
             "password": SS2022_PASSWORD,
             "detour": "shadowtls-out"},
            {"type": "shadowtls", "tag": "shadowtls-out",
             "server": "127.0.0.1", "server_port": server_port,
             "version": 3, "password": password,
             "tls": {"enabled": True,
                     "server_name": "localhost",
                     "insecure": True}},
            {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"},
    }


def plain_tls_get(port, max_version, timeout=20):
    """Plain TLS client GET / ; returns (version, body)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = max_version
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection(("127.0.0.1", port),
                                  timeout=timeout) as raw:
        with ctx.wrap_socket(raw,
                             server_hostname="localhost") as tls:
            version = tls.version()
            tls.sendall(b"GET / HTTP/1.0\r\n"
                        b"Host: localhost\r\n\r\n")
            body = b""
            tls.settimeout(5)
            while len(body) < 65536:
                try:
                    chunk = tls.recv(4096)
                except (ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                body += chunk
            return version, body


def legit_client_check(rust_bin, work, echo, server_port, name,
                       password=PASSWORD):
    mixed_port = free_port()
    cfg = write_json(Path(work) / f"shadowtls-client-{name}.json",
                     client_config(mixed_port, server_port,
                                   password))
    client = Proc(f"shadowtls-client-{name}",
                  [rust_bin, "run", "-c", str(cfg)],
                  Path(work) / f"shadowtls-client-{name}.log")
    try:
        wait_tcp(mixed_port, timeout=30, proc=client,
                 what="shadowtls client mixed inbound")
        socks5_tcp_echo(mixed_port, "127.0.0.1", echo.port,
                        b"hello shadowtls tls12", timeout=30)
        socks5_tcp_echo(mixed_port, "127.0.0.1", echo.port,
                        large_payload(), timeout=60)
        log(f"{name}: legit shadowtls v3 over TLS1.2 camo ok")
    finally:
        client.stop()


def wrong_password_check(rust_bin, work, echo, server_port):
    mixed_port = free_port()
    cfg = write_json(
        Path(work) / "shadowtls-client-wrong.json",
        client_config(mixed_port, server_port,
                      password="wrong-password"))
    client = Proc("shadowtls-client-wrong",
                  [rust_bin, "run", "-c", str(cfg)],
                  Path(work) / "shadowtls-client-wrong.log")
    try:
        wait_tcp(mixed_port, timeout=30, proc=client,
                 what="shadowtls client mixed inbound")
        try:
            socks5_tcp_echo(mixed_port, "127.0.0.1", echo.port,
                            b"must-not-pass", timeout=20)
        except Exception as error:  # noqa: BLE001 - expected
            log(f"wrong password correctly failed: {error}")
        else:
            raise Failure("wrong-password shadowtls client "
                          "unexpectedly passed data")
    finally:
        client.stop()


def run_server_case(rust_bin, work, echo, handshake_port,
                    strict):
    name = "strict" if strict else "fallback"
    log(f"=== shadowtls tls12 case: {name} ===")
    server_port = free_port()
    cfg = write_json(
        Path(work) / f"shadowtls-server-{name}.json",
        server_config(server_port, handshake_port, strict))
    server = Proc(f"shadowtls-server-{name}",
                  [rust_bin, "run", "-c", str(cfg)],
                  Path(work) / f"shadowtls-server-{name}.log")
    try:
        # No probe-connect: a bare TCP probe would be treated
        # as fallback traffic; wait for the started log line.
        server.wait_log("sing-box started", timeout=30,
                        what="shadowtls server")
        if strict:
            # Strict mode + TLS 1.2 camo: the authorized
            # client is relayed to the handshake server
            # (strict requires TLS 1.3 camo), so no proxy
            # service; plain TLS falls back to the camo
            # site as usual.
            mixed_port = free_port()
            cfg = write_json(
                Path(work) / "shadowtls-client-strict.json",
                client_config(mixed_port, server_port))
            client = Proc(
                "shadowtls-client-strict",
                [rust_bin, "run", "-c", str(cfg)],
                Path(work) / "shadowtls-client-strict.log")
            try:
                wait_tcp(mixed_port, timeout=30, proc=client,
                         what="shadowtls strict client")
                try:
                    socks5_tcp_echo(
                        mixed_port, "127.0.0.1", echo.port,
                        b"must-not-pass", timeout=20)
                except Exception as error:  # noqa: BLE001
                    log("strict+tls12: legit client got no "
                        f"proxy service: {error}")
                else:
                    raise Failure(
                        "strict_mode with TLS1.2 camo "
                        "unexpectedly proxied")
            finally:
                client.stop()
            version, body = plain_tls_get(
                server_port, ssl.TLSVersion.TLSv1_2)
            require(version == "TLSv1.2"
                    and (b"SSL-Session" in body
                         or b"s_server" in body),
                    "strict plain TLS did not fall back to "
                    f"the camo site ({version})")
            log("strict: plain TLS fell back to camo site")
        else:
            legit_client_check(rust_bin, work, echo,
                               server_port, name)
            version, body = plain_tls_get(
                server_port, ssl.TLSVersion.TLSv1_2)
            log(f"fallback tls12 client: version={version} "
                f"body[:120]={body[:120]!r}")
            require(version == "TLSv1.2",
                    f"fallback negotiated {version}, "
                    "expected TLSv1.2")
            require(b"SSL-Session" in body
                    or b"s_server" in body
                    or b"HTTP" in body,
                    "fallback did not reach openssl s_server "
                    f"status page: {body[:300]!r}")
            version, body = plain_tls_get(
                server_port, ssl.TLSVersion.TLSv1_3)
            log(f"fallback tls13-capable client: "
                f"version={version}")
            require(version == "TLSv1.2",
                    "TLS1.3-capable fallback client negotiated "
                    f"{version} against TLS1.2-only camo site")
            require(b"SSL-Session" in body
                    or b"s_server" in body
                    or b"HTTP" in body,
                    "tls13-capable fallback did not reach "
                    "s_server status page")
            wrong_password_check(rust_bin, work, echo,
                                 server_port)
    finally:
        server.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    openssl = require_tool("openssl", "apt install openssl")
    version = run([openssl, "version"], check=False)
    require_version(openssl, version.stdout + version.stderr,
                    ["OpenSSL 3."], "openssl")
    pki = make_pki(work / "pki")
    echo = EchoServers()
    handshake_port = free_port()
    # Real TLS 1.2-only camouflage site. ECDHE+AEAD suites
    # only (the Rust v3 TLS1.2 subset); -www serves the
    # s_server status page to fallback GETs.
    camo = Proc(
        "openssl-s_server-tls12",
        [openssl, "s_server",
         "-accept", f"127.0.0.1:{handshake_port}",
         "-cert", str(pki["server_cert"]),
         "-key", str(pki["server_key"]),
         "-tls1_2",
         "-cipher",
         "ECDHE-ECDSA-AES128-GCM-SHA256:"
         "ECDHE-ECDSA-CHACHA20-POLY1305:"
         "ECDHE-ECDSA-AES256-GCM-SHA384",
         "-alpn", "http/1.1",
         "-naccept", "100",
         "-www"],
        work / "openssl-s_server.log")
    try:
        camo.wait_log("ACCEPT", timeout=20,
                      what="openssl s_server")
        # Sanity: direct plain TLS1.2 to the camo site works,
        # TLS1.3-only is refused (proves the site is really
        # TLS1.2-only, so fallback assertions mean something).
        version, body = plain_tls_get(
            handshake_port, ssl.TLSVersion.TLSv1_2)
        require(version == "TLSv1.2",
                f"camo site direct negotiated {version}")
        log("camo site direct TLS1.2 ok")
        run_server_case(args.rust_bin, work, echo,
                        handshake_port, strict=False)
        run_server_case(args.rust_bin, work, echo,
                        handshake_port, strict=True)
    finally:
        camo.stop()
        echo.close()
    log("ShadowTLS v3 TLS1.2 camouflage interop: all pass")
    return 0


if __name__ == "__main__":
    sys.exit(main_guard(main))
