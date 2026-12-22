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
256 KiB + UDP, 0-RTT ticket resumption on the second
connection, native/xorpub/random appearance modes, 1-RTT
forcing, single-relay variants (X25519-only / ML-KEM-768-
only when vlessenc emits both relays), and explicit failure
with a tampered client key.

Xray version is pinned by the workflow (XRAY_VERSION) and
asserted here; a different Xray fails loudly instead of
silently testing another peer.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_common import (  # noqa: E402
    EchoServers, Failure, Proc, free_port, large_payload, log,
    main_guard, require, require_tool, require_version, run,
    socks5_tcp_echo, socks5_udp_echo, wait_tcp, write_json)

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
STRING_RE = re.compile(r"mlkem768x25519plus\.[A-Za-z0-9._\-]+")


def vlessenc_pair(xray):
    out = run([xray, "vlessenc"], timeout=30)
    text = out.stdout + out.stderr
    strings = STRING_RE.findall(text)
    decryption = [s for s in strings
                  if re.search(r"\.(native|xorpub|random)\."
                               r"[0-9]+s\.", s)]
    encryption = [s for s in strings
                  if re.search(r"\.(native|xorpub|random)\."
                               r"[01]rtt\.", s)]
    # Xray 25.9.11 prints two authentication options (X25519
    # first, then ML-KEM-768), each a decryption+encryption
    # pair; use the first (X25519) pair, never mix them.
    require(len(decryption) >= 1
            and len(decryption) == len(encryption),
            "could not parse decryption + encryption pairs "
            f"from `xray vlessenc` output:\n{text[:2000]}")
    log(f"vlessenc offered {len(decryption)} auth pair(s); "
        "using the first (X25519)")
    log(f"vlessenc pair: decryption blocks="
        f"{len(decryption[0].split('.'))} encryption blocks="
        f"{len(encryption[0].split('.'))}")
    return decryption[0], encryption[0]


def key_blocks(value):
    """Split a vlessenc string into (head, padding, keys).
    Key blocks are base64url >= 40 chars; padding blocks are
    short numeric triples (crates/proto/src/outbound/encryption.rs
    parse: fields < 20 chars before keys are padding)."""
    parts = value.split(".")
    head, rest = parts[:3], parts[3:]
    padding = [p for p in rest if len(p) < 20]
    keys = [p for p in rest if len(p) >= 20]
    require(keys, f"no key block in {value[:60]}...")
    require(rest == padding + keys,
            f"unexpected block order in {value[:60]}...")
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


def single_relay_variants(decryption, encryption):
    """(name, decryption, encryption) per relay key when
    vlessenc emitted more than one. Relay kind by decoded
    size class: X25519 private/public blocks are 43 chars,
    ML-KEM seed 86, ML-KEM encapsulation key ~1579."""
    d_head, d_pad, d_keys = key_blocks(decryption)
    e_head, e_pad, e_keys = key_blocks(encryption)
    require(len(d_keys) == len(e_keys),
            f"relay count mismatch decryption {len(d_keys)} "
            f"vs encryption {len(e_keys)}")
    log(f"vlessenc relays: {len(d_keys)} "
        f"(decryption key lens {[len(k) for k in d_keys]}, "
        f"encryption key lens {[len(k) for k in e_keys]})")
    variants = []
    if len(d_keys) > 1:
        for index, (d_key, e_key) in enumerate(
                zip(d_keys, e_keys)):
            kind = ("x25519" if len(e_key) < 100
                    else "mlkem768")
            variants.append((
                f"single-relay-{kind}-{index}",
                rebuild(d_head, d_pad, [d_key]),
                rebuild(e_head, e_pad, [e_key])))
    return variants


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
        except Exception as error:  # noqa: BLE001 - expected
            log(f"tampered key correctly failed: {error}")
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
    decryption, encryption = vlessenc_pair(args.xray_bin)
    echo = EchoServers()
    try:
        run_case(args.rust_bin, args.xray_bin, work, echo,
                 "default-pair", decryption, encryption)
        for mode in ("xorpub", "random"):
            d, e = with_mode(decryption, encryption, mode)
            run_case(args.rust_bin, args.xray_bin, work, echo,
                     f"mode-{mode}", d, e)
        run_case(args.rust_bin, args.xray_bin, work, echo,
                 "force-1rtt", decryption,
                 with_rtt(encryption, "1rtt"))
        for name, d, e in single_relay_variants(
                decryption, encryption):
            run_case(args.rust_bin, args.xray_bin, work, echo,
                     name, d, e)
        tampered_key_case(args.rust_bin, args.xray_bin, work,
                          echo, decryption, encryption)
    finally:
        echo.close()
    log("Xray VLESS decryption interop: all cases pass")
    return 0


if __name__ == "__main__":
    sys.exit(main_guard(main))
