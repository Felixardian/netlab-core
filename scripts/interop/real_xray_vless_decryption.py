#!/usr/bin/env python3
"""Real Xray-core client <-> Rust VLESS decryption server.

The `decryption` inbound field is an SBR extension (official
sing-box has no VLESS encryption/decryption); its wire peer
is Xray-core `proxy/vless/encryption`
(mlkem768x25519plus). Self-pair tests
(crates/box/tests/protocol6.rs vless_decryption_inbound_echo) only
prove Rust-client <-> Rust-server. This script generates the
key pair with the real `xray vlessenc`, puts `decryption` on
the Rust inbound and `encryption` on a real Xray client
(socks inbound -> vless outbound), and checks TCP small +
256 KiB + UDP, a second connection with the same client (not
proof of resumption), native/xorpub/random modes, forced 1-RTT,
both independent authentication pairs and explicit failure
with a tampered client key.

Xray version is pinned by the workflow (XRAY_VERSION) and
asserted here; a different Xray fails loudly instead of
silently testing another peer.
"""
import argparse
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_common import (  # noqa: E402
    EchoServers, Failure, Proc, free_port, large_payload, log,
    main_guard, require, require_tool, require_version, run,
    socks5_tcp_echo, socks5_udp_echo, wait_tcp, write_json)

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
STRING_RE = re.compile(r"mlkem768x25519plus\.[A-Za-z0-9._\-]+")


def vlessenc_pairs(xray):
    # Never forward command output on failure. Both streams may contain
    # generated credentials. The pinned command emits two separate pairs.
    out = run([xray, "vlessenc"], timeout=30, check=False)
    require(out.returncode == 0, "xray vlessenc failed")
    values = STRING_RE.findall(out.stdout)
    require(len(values) == 4, "expected two vlessenc authentication pairs")
    pairs = {}
    for decryption, encryption in zip(values[::2], values[1::2]):
        d_head, _, d_keys = key_blocks(decryption)
        e_head, _, e_keys = key_blocks(encryption)
        require(d_head[1] == e_head[1] == "native"
                and re.fullmatch(r"[0-9]+s", d_head[2])
                and e_head[2] == "0rtt"
                and len(d_keys) == len(e_keys) == 1,
                "unexpected vlessenc output format")
        kind = {(43, 43): "x25519", (86, 1579): "mlkem768"}.get(
            (len(d_keys[0]), len(e_keys[0])))
        require(kind and kind not in pairs, "unexpected authentication pair")
        pairs[kind] = (decryption, encryption)
    return pairs


def key_blocks(value):
    """Split a vlessenc string into (head, padding, keys).
    Key blocks are base64url >= 40 chars; padding blocks are
    short numeric triples (crates/proto/src/outbound/encryption.rs
    parse: fields < 20 chars before keys are padding)."""
    parts = value.split(".")
    head, rest = parts[:3], parts[3:]
    padding = [p for p in rest if len(p) < 20]
    keys = [p for p in rest if len(p) >= 20]
    require(keys, "missing vlessenc key block")
    require(rest == padding + keys,
            "unexpected vlessenc block order")
    return head, padding, keys


def rebuild(head, padding, keys):
    return ".".join(head + padding + keys)


def with_mode(decryption, encryption, mode):
    d_head, d_pad, d_keys = key_blocks(decryption)
    e_head, e_pad, e_keys = key_blocks(encryption)
    d_head[1] = mode
    e_head[1] = mode
    return (rebuild(d_head, d_pad, d_keys),
            rebuild(e_head, e_pad, e_keys))


def with_rtt(encryption, rtt):
    head, pad, keys = key_blocks(encryption)
    head[2] = rtt
    return rebuild(head, pad, keys)


def rust_server_config(port, decryption):
    return {
        "log": {"level": "info"},
        "inbounds": [{
            "type": "vless", "tag": "vin",
            "listen": "127.0.0.1", "listen_port": port,
            "users": [{"name": "u", "uuid": UUID}],
            "decryption": decryption}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }


def xray_client_config(socks_port, server_port, encryption):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1",
            "port": socks_port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": server_port,
                "users": [{"id": UUID,
                           "encryption": encryption}]}]},
            "streamSettings": {"network": "tcp",
                               "security": "none"}}],
    }


def run_case(rust_bin, xray, work, echo, name, decryption,
             encryption, second_connection=True):
    log(f"=== xray vless decryption case: {name} ===")
    server_port, socks_port = free_port(), free_port()
    server_cfg = write_json(
        Path(work) / f"xray-server-{name}.json",
        rust_server_config(server_port, decryption))
    client_cfg = write_json(
        Path(work) / f"xray-client-{name}.json",
        xray_client_config(socks_port, server_port, encryption))
    server = Proc(f"rust-vless-{name}",
                  [rust_bin, "run", "-c", str(server_cfg)],
                  Path(work) / f"xray-server-{name}.log")
    client = None
    try:
        wait_tcp(server_port, timeout=30, proc=server,
                 what="rust vless decryption inbound")
        client = Proc(f"xray-client-{name}",
                      [xray, "run", "-c", str(client_cfg)],
                      Path(work) / f"xray-client-{name}.log")
        wait_tcp(socks_port, timeout=30, proc=client,
                 what="xray socks inbound")
        src, _ = socks5_tcp_echo(socks_port, "127.0.0.1",
                                 echo.port, b"hello xray",
                                 timeout=30)
        log(f"{name}: tcp small ok (src {src})")
        socks5_tcp_echo(socks_port, "127.0.0.1", echo.port,
                        large_payload(), timeout=60)
        log(f"{name}: tcp 256KiB ok")
        socks5_udp_echo(socks_port, "127.0.0.1", echo.port,
                        b"xray-udp-ping", timeout=30)
        log(f"{name}: udp ok")
        if second_connection:
            # 0-RTT ticket resumption when encryption says
            # 0rtt; a plain second handshake otherwise. Either
            # way the same Xray process must keep working.
            socks5_tcp_echo(socks_port, "127.0.0.1", echo.port,
                            b"second connection", timeout=30)
            log(f"{name}: second connection ok")
    finally:
        if client is not None:
            client.stop()
        server.stop()


def tampered_key_case(rust_bin, xray, work, echo, decryption,
                      encryption):
    log("=== xray tampered-key negative case ===")
    head, pad, keys = key_blocks(encryption)
    key = keys[0]
    flipped = ("A" if key[0] != "A" else "B") + key[1:]
    bad = rebuild(head, pad, [flipped] + keys[1:])
    server_port, socks_port = free_port(), free_port()
    server_cfg = write_json(
        Path(work) / "xray-server-tampered.json",
        rust_server_config(server_port, decryption))
    client_cfg = write_json(
        Path(work) / "xray-client-tampered.json",
        xray_client_config(socks_port, server_port, bad))
    server = Proc("rust-vless-tampered",
                  [rust_bin, "run", "-c", str(server_cfg)],
                  Path(work) / "xray-server-tampered.log")
    client = None
    try:
        wait_tcp(server_port, timeout=30, proc=server,
                 what="rust vless decryption inbound")
        client = Proc("xray-client-tampered",
                      [xray, "run", "-c", str(client_cfg)],
                      Path(work) / "xray-client-tampered.log")
        wait_tcp(socks_port, timeout=30, proc=client,
                 what="xray socks inbound")
        try:
            socks5_tcp_echo(socks_port, "127.0.0.1", echo.port,
                            b"must-not-pass", timeout=20)
        except (Failure, ConnectionError) as error:
            require(client.poll() is None and server.poll() is None,
                    "peer exited during negative control")
            if isinstance(error, Failure):
                require(str(error).startswith(("echo closed", "socks connect reply code")),
                        "unexpected failure during negative control")
            log(f"tampered key rejected ({type(error).__name__})")
        else:
            raise Failure("tampered encryption key "
                          "unexpectedly passed data")
    finally:
        if client is not None:
            client.stop()
        server.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--xray-bin", required=True)
    parser.add_argument("--xray-version", required=True,
                        help="pinned version, e.g. 25.9.11")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args()
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    require_tool("openssl", "for completeness of the job env")
    version = run([args.xray_bin, "version"], check=False)
    require_version(args.xray_bin,
                    version.stdout + version.stderr,
                    [args.xray_version], "Xray-core")
    pairs = vlessenc_pairs(args.xray_bin)
    # Only the summary is inside the uploaded artifact directory. Child
    # logs (including startup failures) and configs stay in private scratch.
    with tempfile.TemporaryDirectory(prefix="vless-interop-") as tmp, \
            (work / "summary.txt").open("w", encoding="utf-8") as summary:
        echo = EchoServers(bind="127.0.0.1")
        current = "setup"
        try:
            for kind, (decryption, encryption) in pairs.items():
                for mode in ("native", "xorpub", "random"):
                    current = f"{kind}-{mode}"
                    d, e = with_mode(decryption, encryption, mode)
                    run_case(args.rust_bin, args.xray_bin, tmp, echo,
                             current, d, e)
                    print(current, "PASS", file=summary, flush=True)
                current = f"{kind}-force-1rtt"
                run_case(args.rust_bin, args.xray_bin, tmp, echo,
                         current, decryption, with_rtt(encryption, "1rtt"))
                print(current, "PASS", file=summary, flush=True)
            current = "x25519-tampered"
            tampered_key_case(args.rust_bin, args.xray_bin, tmp, echo,
                              *pairs["x25519"])
            print(current, "REJECTED", file=summary)
        except Exception as error:
            # real_common.wait_tcp may include a child log tail.
            reason = type(error).__name__
            print(current, "FAIL", reason, file=summary)
            raise Failure(f"{current} failed ({reason})") from None
        finally:
            echo.close()
    log("Xray VLESS decryption interop: all cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main_guard(main))
