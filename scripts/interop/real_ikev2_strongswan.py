#!/usr/bin/env python3
"""Real strongSwan charon <-> Rust ikev2-client endpoint.

Covers what the self-pair tests in crates/box/tests/endpoint.rs
cannot: a third-party IKEv2 responder (strongSwan, kernel
XFRM ESP) with PSK, X.509 certificate and EAP-TLS client
authentication, CFG address assignment, TCP+UDP data through
the tunnel, Child/IKE SA rekey + DPD idle survival + Delete
on shutdown + reconnect (SA lifecycle), and explicit AUTH
failure with a wrong PSK.

Reference: official sing-box option/ikev2.go +
protocol/ikev2/{client,server}.go (delegates to
sagernet/sing-ikev2); wire RFC 7296/3948/4106/5282. The Rust
client offers only ENCR_AES_GCM_16-256 + PRF_HMAC_SHA2_256 +
DH curve25519/ecp256 (crates/endpoint/src/ikev2.rs sa_payload), so
charon proposals are pinned to that suite; ESP is always
UDP-encapsulated (transport=udp_encapsulation, NAT-T float
to 4500).

Privileged: charon needs CAP_NET_ADMIN for XFRM and binds
UDP 500/4500. Run in the interop workflow real-servers job
(sudo on the runner); locally only with root. Any missing
piece fails loudly; nothing is skipped.

Ubuntu packaging trap: the gcm + openssl plugins live in
libstrongswan-standard-plugins, not in the extra-plugins
packages. Without them charon happily selects
AES_GCM_16/PRF_HMAC_SHA2_256/CURVE_25519 in IKE_SA_INIT and
only fails at IKE_AUTH with "ENCRYPTION_ALGORITHM
AES_GCM_16 (key size 256) not supported! / key derivation
failed" -- that is a missing AEAD implementation on the
server side, not a client PRF/DH/KDF mismatch (RFC 7296
section 2.14 derivation is pinned by a known-answer test in
crates/endpoint/src/ikev2.rs). require_algorithms() below turns
that into an explicit pre-flight failure.
"""
import argparse
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_common import (  # noqa: E402
    EchoServers, Failure, Proc, check_tunnel_src,
    endpoint_client_config, free_port, large_payload, log,
    main_guard, make_pki, require, require_tool,
    require_version, run, setup_vpn_host_network,
    socks5_tcp_echo, socks5_udp_echo, start_rust_client, sudo)

POOL = "10.10.0.0/24"
ECHO_IP = "10.99.0.1"
SERVER_ID = "vpn.example.com"
CLIENT_ID = "client.example.com"
PSK = "real-interop-psk-secret"
# The runner image's system strongSwan service can restart
# its own charon and replace /var/run/charon.vici, after
# which swanctl gets "Connection refused" against the stale
# socket file while our charon (and the IKE SA) is still
# alive (dispatches 50863498736/50865050322: data checks
# passed, --list-sas could not connect). A private vici
# socket path is not an option: Ubuntu's AppArmor profile
# for charon only permits binding the default path
# (dispatch 50867851840: Permission denied). So main()
# stops and masks the system units instead.


def swanctl_conf(auth, child_rekey="120s", ike_rekey="300s"):
    if auth == "psk":
        local_auth = "psk"
        remote_auth = "psk"
        extra_local = ""
        extra_remote = ""
        secrets = f"""
secrets {{
    ike-psk {{
        id-1 = {SERVER_ID}
        id-2 = {CLIENT_ID}
        secret = "{PSK}"
    }}
}}
"""
        authorities = ""
    elif auth == "cert":
        local_auth = "pubkey"
        remote_auth = "pubkey"
        extra_local = "certs = server.pem"
        extra_remote = ""
        secrets = ""
        authorities = """
authorities {
    interop-ca {
        cacert = ca.pem
    }
}
"""
    elif auth == "eap-tls":
        local_auth = "pubkey"
        remote_auth = "eap-tls"
        extra_local = "certs = server.pem"
        extra_remote = f"eap_id = {CLIENT_ID}"
        secrets = ""
        authorities = """
authorities {
    interop-ca {
        cacert = ca.pem
    }
}
"""
    else:
        raise Failure(f"unknown auth case {auth}")
    return f"""
connections {{
    interop {{
        version = 2
        proposals = aes256gcm16-prfsha256-curve25519-ecp256
        rekey_time = {ike_rekey}
        dpd_delay = 10s
        dpd_timeout = 90s
        pools = pool
        local {{
            auth = {local_auth}
            id = {SERVER_ID}
            {extra_local}
        }}
        remote {{
            auth = {remote_auth}
            id = {CLIENT_ID}
            {extra_remote}
        }}
        children {{
            net {{
                local_ts = 0.0.0.0/0
                esp_proposals = aes256gcm16
                rekey_time = {child_rekey}
                dpd_action = clear
            }}
        }}
    }}
}}
pools {{
    pool {{
        addrs = {POOL}
        dns = 1.1.1.1
    }}
}}
{secrets}
{authorities}
"""


def install_swanctl(work, pki, auth, **kwargs):
    """Install config + credentials into /etc/swanctl (charon
    credential dirs) and (re)load. Test material only."""
    conf = Path(work) / f"swanctl-{auth}.conf"
    conf.write_text(swanctl_conf(auth, **kwargs))
    sudo(["install", "-m", "0644", str(conf),
          "/etc/swanctl/swanctl.conf"])
    sudo(["install", "-m", "0644", str(pki["ca"]),
          "/etc/swanctl/x509ca/ca.pem"])
    sudo(["install", "-m", "0644", str(pki["server_cert"]),
          "/etc/swanctl/x509/server.pem"])
    sudo(["install", "-m", "0600", str(pki["server_key"]),
          "/etc/swanctl/private/server-key.pem"])
    # swanctl loads private keys listed in secrets{} or found
    # in private/ only when referenced; reference explicitly.
    with open(conf, "a") as handle:
        handle.write("""
secrets {
    private-interop-server {
        file = server-key.pem
    }
}
""")
    sudo(["install", "-m", "0644", str(conf),
          "/etc/swanctl/swanctl.conf"])
    out = sudo(["swanctl", "--load-all", "--noprompt"],
               timeout=30).stdout
    log(f"swanctl --load-all ({auth}):\n{out.strip()}")
    require("loaded connection 'interop'" in out
            or "successfully loaded" in out,
            f"swanctl did not load connection for {auth}:\n{out}")


def require_algorithms():
    """Pre-flight: charon must actually implement the pinned
    suite, not just select it. Proposal selection does not
    check for a registered AEAD implementation, so a charon
    without the gcm plugin (Ubuntu:
    libstrongswan-standard-plugins) selects AES_GCM_16 and
    then fails IKE_AUTH key derivation. Fail here instead,
    naming the missing algorithm."""
    out = sudo(["swanctl", "--list-algs"], timeout=30,
               check=False)
    algs = out.stdout + out.stderr
    log(f"swanctl --list-algs:\n{algs.strip()}")
    for name in ("AES_GCM_16", "SHA2_256", "CURVE_25519",
                 "ECP_256"):
        require(name in algs,
                f"charon does not implement {name} "
                "(swanctl --list-algs); on Ubuntu install "
                "libstrongswan-standard-plugins (gcm + "
                "openssl plugins) -- without it IKE_AUTH "
                "fails with 'key derivation failed' after "
                f"selecting the proposal:\n{algs[-2000:]}")


def list_sas():
    # Dispatch 50863498736: data checks passed with the SA
    # ESTABLISHED in the charon log, but --list-sas returned
    # empty instantly and charon never saw a vici connection
    # for it; stderr/rc were discarded, so the cause was
    # invisible. Surface diagnostics and retry briefly; the
    # callers' ESTABLISHED/INSTALLED assertions are unchanged.
    last = ""
    for attempt in range(10):
        proc = sudo(["swanctl", "--list-sas"], timeout=30,
                    check=False)
        if proc.stdout.strip():
            return proc.stdout
        last = (f"rc={proc.returncode} "
                f"stderr={proc.stderr.strip()!r}")
        if attempt < 9:
            time.sleep(1)
    log(f"swanctl --list-sas empty after retries: {last}")
    return ""


def wait_sas_empty(timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if "ESTABLISHED" not in list_sas():
            return True
        time.sleep(0.5)
    return False


def client_endpoint(auth, pki, psk=PSK):
    endpoint = {
        "type": "ikev2-client", "tag": "ike",
        "server": "127.0.0.1",
        # NAT-T port directly: the client sends the non-ESP
        # marker from SA_INIT when udp_encapsulation is set,
        # which belongs on 4500, not 500.
        "server_port": 4500,
        "transport": "udp_encapsulation",
        "local_id": CLIENT_ID,
        "remote_id": SERVER_ID,
    }
    if auth == "psk":
        endpoint["pre_shared_key"] = psk
    elif auth == "cert":
        endpoint["certificate_path"] = str(pki["ca"])
        endpoint["client_certificate_path"] = str(
            pki["client_cert"])
        endpoint["client_key_path"] = str(pki["client_key"])
    elif auth == "eap-tls":
        endpoint["certificate_path"] = str(pki["ca"])
        endpoint["eap_tls"] = {
            "identity": CLIENT_ID,
            "server_name": SERVER_ID,
            "certificate_path": str(pki["ca"]),
            "client_certificate_path": str(pki["client_cert"]),
            "client_key_path": str(pki["client_key"]),
        }
    return endpoint


def data_checks(mixed_port, echo, what):
    src, _ = socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                             b"hello strongswan", timeout=30)
    check_tunnel_src(src, POOL, f"{what} tcp")
    payload = large_payload()
    src, _ = socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                             payload, timeout=60)
    check_tunnel_src(src, POOL, f"{what} tcp-256k")
    src, _ = socks5_udp_echo(mixed_port, ECHO_IP, echo.port,
                             b"ikev2-udp-ping", timeout=30)
    check_tunnel_src(src, POOL, f"{what} udp")


def run_auth_case(rust_bin, work, pki, echo, auth,
                  lifecycle=False):
    log(f"=== ikev2 auth case: {auth} ===")
    if lifecycle:
        # Short lifetimes so peer-initiated Child + IKE rekey
        # and DPD idle all happen inside the case window.
        install_swanctl(work, pki, auth, child_rekey="30s",
                        ike_rekey="60s")
    else:
        install_swanctl(work, pki, auth)
    mixed_port = free_port()
    config = endpoint_client_config(
        mixed_port, client_endpoint(auth, pki))
    client = start_rust_client(rust_bin, config, work,
                               f"ike-client-{auth}")
    try:
        try:
            data_checks(mixed_port, echo, auth)
        except Exception:
            # Capture XFRM counters while the SA is still
            # installed: inbound packets=0 means client ESP
            # never decapsulated, outbound=0 means the return
            # path (policy/route) dropped it, both >0 points
            # at client decrypt/inner stack. The main_guard
            # dump runs after teardown and shows nothing.
            for cmd in (["ip", "-s", "xfrm", "state"],
                        ["ip", "xfrm", "policy"],
                        ["ip", "rule"],
                        ["ip", "route", "show", "table", "all"],
                        ["sysctl", "net.ipv4.conf.all.rp_filter",
                         "net.ipv4.conf.lo.rp_filter"],
                        ["ss", "-tan"],
                        ["iptables", "-L", "-v", "-n"],
                        ["ip", "route", "get", "10.10.0.1",
                         "from", "10.99.0.1"]):
                proc = sudo(cmd, check=False)
                log(f"data-check failure dump $ {' '.join(cmd)}:\n"
                    f"{proc.stdout[-3000:]}{proc.stderr[-500:]}")
            log("data-check failure list-sas:\n"
                + list_sas().strip())
            raise
        sas = list_sas()
        log(f"swanctl --list-sas ({auth}):\n{sas.strip()}")
        require("ESTABLISHED" in sas,
                f"{auth}: charon shows no ESTABLISHED IKE SA")
        require("INSTALLED" in sas and "TUNNEL" in sas,
                f"{auth}: charon shows no INSTALLED TUNNEL "
                "CHILD SA")
        if lifecycle:
            lifecycle_checks(mixed_port, echo, work)
    finally:
        rc = client.stop()
        log(f"ike client {auth} stopped rc={rc}")
    # Delete on shutdown: charon must drop the SA promptly,
    # not wait for DPD timeout.
    require(wait_sas_empty(timeout=25),
            f"{auth}: IKE SA still ESTABLISHED 25s after "
            "client shutdown (Delete not sent/honored):\n"
            + list_sas())
    log(f"{auth}: SA deleted after client shutdown ok")


def lifecycle_checks(mixed_port, echo, work):
    """Wait through DPD idle + Child rekey (30s) + IKE rekey
    (60s), then prove data still flows on the rekeyed SAs."""
    charon_log = Path(work) / "charon-stdout.log"
    deadline = time.time() + 150
    saw_child_rekey = False
    saw_ike_rekey = False
    while time.time() < deadline:
        text = (charon_log.read_text(errors="replace")
                if charon_log.exists() else "")
        # charon 5.9 logs "queueing CHILD_REKEY task" /
        # "queueing IKE_REKEY task" (dispatch 50882701066:
        # both rekeys completed, old regex never matched).
        saw_child_rekey = saw_child_rekey or bool(
            re.search(r"CHILD_REKEY|rekeying CHILD_SA", text))
        saw_ike_rekey = saw_ike_rekey or bool(
            re.search(r"IKE_REKEY|rekeying IKE_SA", text))
        if saw_child_rekey and saw_ike_rekey:
            break
        time.sleep(2)
    require(saw_child_rekey,
            "no peer-initiated CHILD_SA rekey in charon log "
            f"within 150s; tail:\n"
            f"{charon_log.read_text(errors='replace')[-3000:]}")
    require(saw_ike_rekey,
            "no peer-initiated IKE_SA rekey in charon log "
            "within 150s")
    log("child + IKE rekey observed in charon log")
    sas = list_sas()
    require("ESTABLISHED" in sas and "INSTALLED" in sas,
            f"SA not established after rekey:\n{sas}")
    # DPD ran during the idle wait (dpd_delay=10s); data must
    # still flow, proving DPD probes were answered.
    data_checks(mixed_port, echo, "psk-after-rekey")


def wrong_psk_case(rust_bin, work, pki, echo):
    log("=== ikev2 wrong-PSK negative case ===")
    install_swanctl(work, pki, "psk")
    mixed_port = free_port()
    config = endpoint_client_config(
        mixed_port, client_endpoint("psk", pki, psk="wrong-psk"))
    try:
        client = start_rust_client(rust_bin, config, work,
                                   "ike-client-wrong-psk")
    except Failure as error:
        # Endpoint connect failure at startup is also an
        # explicit auth failure, as long as no SA exists.
        log(f"wrong PSK correctly failed at startup: {error}")
        require("ESTABLISHED" not in list_sas(),
                "wrong PSK left an ESTABLISHED SA in charon")
        return
    try:
        try:
            socks5_tcp_echo(mixed_port, ECHO_IP, echo.port,
                            b"must-not-pass", timeout=20)
        except Exception as error:  # noqa: BLE001 - expected
            log(f"wrong PSK correctly failed: {error}")
        else:
            raise Failure("wrong PSK unexpectedly passed data")
        require("ESTABLISHED" not in list_sas(),
                "wrong PSK left an ESTABLISHED SA in charon")
    finally:
        client.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    # Ubuntu ships charon outside PATH (/usr/lib/ipsec/charon).
    charon = next(
        (c for c in ("/usr/lib/ipsec/charon",
                     "/usr/libexec/ipsec/charon")
         if Path(c).exists()), None)
    require(charon is not None,
            "charon binary not found in /usr/lib/ipsec "
            "(apt install strongswan); refusing to skip")
    require_tool("swanctl", "apt install strongswan-swanctl")
    version = run([charon, "--version"], check=False)
    require_version(charon, version.stdout + version.stderr,
                    ["strongSwan 5.9", "strongSwan 6."],
                    "strongSwan charon")
    sudo(["true"])  # explicit privilege check, no silent skip
    setup_vpn_host_network(ECHO_IP)
    # Deterministic return path for tunnel traffic: charon
    # installs its VIP route in table 220, but on some
    # runner runs replies to the assigned address never
    # reached the XFRM out policy (dispatch 50874906148:
    # inbound SA 6 packets decapsulated, outbound SA 0).
    # A main-table route for the pool via lo makes the
    # locally generated reply hit the out policy reliably;
    # ESP itself is still kernel XFRM end to end.
    # Route via the default-route device, not lo: a route
    # via 127.0.0.1/dev lo makes the VIP a local destination
    # (route get shows cache <local>), and locally delivered
    # replies bypass the XFRM out policy entirely (outbound
    # SA stays 0 packets, dispatch 50881172884). On-link via
    # eth0, the reply is forwarded and XFRM-encapsulated.
    default_dev = "eth0"
    route_out = run(["ip", "route", "show", "default"],
                    check=False).stdout.split()
    if "dev" in route_out:
        default_dev = route_out[route_out.index("dev") + 1]
    sudo(["ip", "route", "replace", POOL, "dev", default_dev])
    # Disable TX checksum offload on lo: replies generated
    # locally carry a partial (placeholder) TCP checksum
    # that XFRM tunnel encapsulation encrypts as-is on this
    # kernel/runner combination, so the client stack drops
    # every SYN-ACK for bad checksum (tcpdump evidence in
    # dispatch 50878132189: SYN cksum correct, SYN-ACK
    # cksum incorrect, no ACK). Forcing software checksum
    # completion makes the inner packet valid before ESP.
    proc = sudo(["ethtool", "-K", "lo", "tx", "off"],
                check=False)
    log(f"ethtool -K lo tx off rc={proc.returncode} "
        f"{proc.stderr.strip()}")
    pki = make_pki(work / "pki")
    echo = EchoServers()

    # charon stderr log so rekey/DPD evidence is assertable.
    # (A filelog section named by path does not parse on
    # strongSwan 5.9: the dot in charon.log is a syntax
    # error, quoted or not.)
    logging_conf = work / "charon-logging.conf"
    logging_conf.write_text("""
charon {
    install_routes = no
    filelog {
        stderr {
            time_format = %b %e %T
            default = 2
            flush_line = yes
        }
    }
}
""")
    sudo(["install", "-m", "0644", str(logging_conf),
          "/etc/strongswan.d/charon-logging.conf"])
    # The runner image may already run charon (apt postinst):
    # a stale pid/vici socket makes our charon exit with
    # "already running" while the socket file lingers.
    # Stop the system service too so it cannot restart a
    # competing charon mid-case (best effort; unit names
    # vary by packaging).
    for unit in ("strongswan", "strongswan-starter", "ipsec"):
        sudo(["systemctl", "stop", unit], check=False)
        sudo(["systemctl", "mask", unit], check=False)
    sudo(["pkill", "-x", "charon"], check=False)
    sudo(["rm", "-f", "/var/run/charon.pid",
          "/var/run/charon.vici"], check=False)
    time.sleep(1)
    charon_proc = Proc(
        "charon",
        ["sudo", "-n", charon],
        work / "charon-stdout.log")
    # Packet capture for data-plane diagnosis: inner tunnel
    # packets appear on lo after XFRM decapsulation, so this
    # shows whether SYNs reach the echo server and whether
    # replies leave (checksums included with -v).
    tcpdump_proc = None
    if Path("/usr/bin/tcpdump").exists():
        tcpdump_proc = Proc(
            "tcpdump",
            ["sudo", "-n", "tcpdump", "-i", "lo", "-nn", "-v",
             "-l", "host 10.10.0.1 or host 10.99.0.1"],
            work / "tcpdump.log")
    try:
        # Wait for the vici socket swanctl talks to.
        deadline = time.time() + 30
        while not Path("/var/run/charon.vici").exists():
            require(time.time() < deadline,
                    "charon vici socket did not appear in 30s; "
                    f"stdout log:\n{charon_proc.log_text()[-2000:]}")
            # charon may daemonize (parent exits) or stay in
            # foreground depending on build; the vici socket
            # is the readiness signal either way.
            time.sleep(0.3)
        log("charon up, vici socket present")
        require_algorithms()
        run_auth_case(args.rust_bin, work, pki, echo, "psk",
                      lifecycle=True)
        # Reconnect after Delete (fresh client process).
        run_auth_case(args.rust_bin, work, pki, echo, "psk")
        run_auth_case(args.rust_bin, work, pki, echo, "cert")
        run_auth_case(args.rust_bin, work, pki, echo, "eap-tls")
        wrong_psk_case(args.rust_bin, work, pki, echo)
    finally:
        sudo(["swanctl", "--terminate", "--ike", "interop"],
             check=False)
        sudo(["pkill", "-x", "charon"], check=False)
        charon_proc.stop(timeout=5)
        if tcpdump_proc is not None:
            sudo(["pkill", "-x", "tcpdump"], check=False)
            tcpdump_proc.stop(timeout=5)
        echo.close()
    log("strongSwan IKEv2 interop: all cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main_guard(main))
