#!/usr/bin/env python3
"""Real ocserv <-> Rust openconnect endpoint.

Covers what the fake-gateway tests in crates/box/tests/endpoint.rs
cannot: a third-party AnyConnect server (ocserv, kernel tun)
with plain password authentication, CSTP data channel,
DTLS 1.2 PSK data channel (dtls-psk=true, dtls-legacy=false
so the legacy pre-draft DTLS cannot mask a PSK failure),
DTLS failure fallback to CSTP (server offers no DTLS-PSK,
and UDP firewalled while DTLS is offered), IPv4 pool address
allocation, long-lived connection across DPD/keepalive
intervals, and explicit authentication failure.

Reference: official sing-box option/openconnect.go +
protocol/openconnect/{endpoint,client}.go; wire per
draft-mavrogiannopoulos-openconnect. The Rust client offers
only DTLS-PSK negotiation (crates/endpoint/src/openconnect.rs);
legacy AnyConnect DTLS is an explicit deviation there, so
ocserv is configured with dtls-legacy=false throughout.

Privileged: ocserv needs /dev/net/tun and root to create the
tun device. Run in the interop workflow real-servers job.
Any missing piece fails loudly; nothing is skipped.
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_common import (  # noqa: E402
    EchoServers, Failure, Proc, check_tunnel_src,
    endpoint_client_config, free_port, large_payload, log,
    main_guard, make_pki, require, require_tool,
    require_version, run, setup_vpn_host_network,
    socks5_tcp_echo, socks5_udp_echo, start_rust_client, sudo,
    wait_tcp)

POOL = "10.20.0.0/24"
ECHO_IP = "10.99.0.1"
USERNAME = "alice"
PASSWORD = "real-interop-password"


def ocserv_conf(work, pki, port, dtls_psk):
    conf = Path(work) / f"ocserv-{port}.conf"
    conf.write_text(f"""
auth = "plain[{work}/ocpasswd]"
tcp-port = {port}
udp-port = {port}
# No run-as-user drop: the worker (nobody) cannot connect to
# the root-owned sec-mod socket in the work dir and every
# TLS handshake dies with GnuTLS internal error. CI-only.
socket-file = {work}/ocserv-{port}.sock
pid-file = {work}/ocserv-{port}.pid
server-cert = {pki['server_cert']}
server-key = {pki['server_key']}
ca-cert = {pki['ca']}
ipv4-network = 10.20.0.0
ipv4-netmask = 255.255.255.0
dns = 1.1.1.1
route = {ECHO_IP}/255.255.255.255
device = vpns
predictable-ips = true
cisco-client-compat = false
dtls-psk = {'true' if dtls_psk else 'false'}
dtls-legacy = false
try-mtu-discovery = false
compression = false
dpd = 30
mobile-dpd = 30
keepalive = 30
cookie-timeout = 600
auth-timeout = 60
max-clients = 8
max-same-clients = 4
use-occtl = false
log-level = 3
""")
    return conf


def start_ocserv(work, pki, dtls_psk):
    port = free_port()
    conf = ocserv_conf(work, pki, port, dtls_psk)
    proc = Proc(
        f"ocserv-{port}",
        ["sudo", "-n", "ocserv", "-f", "-c", str(conf),
         "-d", "3"],
        Path(work) / f"ocserv-{port}.log")
    wait_tcp(port, timeout=30, proc=proc, what="ocserv")
    log(f"ocserv up on {port} dtls-psk={dtls_psk}")
    return proc, port


def client_config(mixed_port, server_port, password=PASSWORD,
                  no_udp=False):
    endpoint = {
        "type": "openconnect", "tag": "oc",
        "server": f"https://127.0.0.1:{server_port}",
        "username": USERNAME, "password": password,
        "tls": {"insecure": True, "server_name": "localhost"},
    }
    if no_udp:
        endpoint["no_udp"] = True
    return endpoint_client_config(mixed_port, endpoint)


def data_checks(mixed_port, echo, what):
    src, _ = socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                             b"hello ocserv", timeout=30)
    check_tunnel_src(src, POOL, f"{what} tcp")
    src, _ = socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                             large_payload(), timeout=60)
    check_tunnel_src(src, POOL, f"{what} tcp-256k")
    src, _ = socks5_udp_echo(mixed_port, ECHO_IP, echo.port,
                             b"ocserv-udp-ping", timeout=30)
    check_tunnel_src(src, POOL, f"{what} udp")


def run_case(rust_bin, work, pki, echo, name, dtls_psk,
             expect_log, forbid_log=None, no_udp=False,
             block_udp=False, long_lived=False):
    log(f"=== openconnect case: {name} ===")
    server, port = start_ocserv(work, pki, dtls_psk)
    mixed_port = free_port()
    if block_udp:
        # DTLS is offered but UDP never reaches ocserv: the
        # client must time out DTLS and fall back to CSTP.
        sudo(["iptables", "-I", "INPUT", "-p", "udp",
              "--dport", str(port), "-j", "DROP"])
    client = None
    try:
        client = start_rust_client(
            rust_bin,
            client_config(mixed_port, port, no_udp=no_udp),
            work, f"oc-client-{name}")
        data_checks(mixed_port, echo, name)
        client_log = client.log_text()
        if expect_log is not None:
            require(expect_log in client_log,
                    f"{name}: expected client log {expect_log!r}; "
                    f"log tail:\n{client_log[-3000:]}")
        if forbid_log:
            require(forbid_log not in client_log,
                    f"{name}: forbidden client log "
                    f"{forbid_log!r} present (silent fallback?)")
        if long_lived:
            # dpd/keepalive are 30s on ocserv; idle past two
            # intervals, then prove the same session (same
            # client process, DTLS channel) still carries data.
            log(f"{name}: idling 70s across DPD/keepalive")
            time.sleep(70)
            require(client.poll() is None,
                    f"{name}: client exited during idle")
            data_checks(mixed_port, echo, f"{name}-after-idle")
            require("running CSTP-only" not in client.log_text(),
                    f"{name}: DTLS dropped to CSTP during idle")
        log(f"{name}: pass")
    finally:
        if client is not None:
            client.stop()
        if block_udp:
            sudo(["iptables", "-D", "INPUT", "-p", "udp",
                  "--dport", str(port), "-j", "DROP"],
                 check=False)
        sudo(["pkill", "-x", "ocserv"], check=False)
        server.stop(timeout=5)


def wrong_password_case(rust_bin, work, pki, echo):
    log("=== openconnect wrong-password negative case ===")
    server, port = start_ocserv(work, pki, dtls_psk=True)
    mixed_port = free_port()
    try:
        client = start_rust_client(
            rust_bin,
            client_config(mixed_port, port, password="wrong"),
            work, "oc-client-wrong-password")
    except Failure as error:
        log(f"wrong password correctly failed at startup: "
            f"{error}")
        sudo(["pkill", "-x", "ocserv"], check=False)
        server.stop(timeout=5)
        return
    try:
        try:
            socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                            b"must-not-pass", timeout=25)
        except Exception as error:  # noqa: BLE001 - expected
            log(f"wrong password correctly failed: {error}")
        else:
            raise Failure("wrong password unexpectedly passed")
    finally:
        client.stop()
        sudo(["pkill", "-x", "ocserv"], check=False)
        server.stop(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    ocserv = require_tool("ocserv", "apt install ocserv")
    ocpasswd = require_tool("ocpasswd", "apt install ocserv")
    version = run([ocserv, "--version"], check=False)
    require_version(ocserv, version.stdout + version.stderr,
                    ["ocserv 1.2", "ocserv 1.3",
                     "OpenConnect VPN Server 1.2",
                     "OpenConnect VPN Server 1.3"], "ocserv")
    sudo(["true"])
    require(Path("/dev/net/tun").exists(),
            "/dev/net/tun missing; ocserv cannot create its "
            "tun device (privileged job required)")
    setup_vpn_host_network(ECHO_IP)
    pki = make_pki(work / "pki")
    run([ocpasswd, "-c", str(work / "ocpasswd"), USERNAME],
        input_text=f"{PASSWORD}\n{PASSWORD}\n")
    echo = EchoServers()
    try:
        run_case(args.rust_bin, work, pki, echo, "dtls",
                 dtls_psk=True,
                 expect_log="DTLS data channel established",
                 forbid_log="running CSTP-only",
                 long_lived=True)
        run_case(args.rust_bin, work, pki, echo,
                 "cstp-no-dtls-offer", dtls_psk=False,
                 expect_log="server did not offer DTLS-PSK, "
                            "running CSTP-only")
        run_case(args.rust_bin, work, pki, echo,
                 "dtls-blocked-fallback", dtls_psk=True,
                 expect_log="running CSTP-only",
                 block_udp=True)
        run_case(args.rust_bin, work, pki, echo, "no-udp",
                 dtls_psk=True,
                 expect_log=None,
                 forbid_log="DTLS data channel established",
                 no_udp=True)
        wrong_password_case(args.rust_bin, work, pki, echo)
    finally:
        echo.close()
    log("ocserv OpenConnect interop: all cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main_guard(main))
