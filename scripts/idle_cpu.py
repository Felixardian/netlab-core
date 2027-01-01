#!/usr/bin/env python3
"""Measure the actual Hub and Go TUN stack after a local TCP window change.

Requires the sing-box-ffi cdylib and Python 3.9+ on Unix. Uses a packet
socketpair, loopback listeners and generated, process-local test identities.
Hysteria2 requires an OpenSSL executable with req -addext on PATH.
The CPU clock includes Python and all native threads. No VPN is installed.
"""

import argparse
import ctypes as c
import json
import os
import queue
import select
import socket
import struct
import subprocess
import tempfile
import time
import uuid
from contextlib import ExitStack
from pathlib import Path


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


class Hub:
    def __init__(self, library):
        self.lib = lib = c.CDLL(str(library.resolve()))
        self.responses = queue.Queue()
        callback = c.CFUNCTYPE(c.c_bool, c.c_void_p, c.c_void_p, c.c_size_t)
        self.deliver = callback(self.receive)
        lib.sbffi_hub_open_callback.argtypes = [callback, c.c_void_p, c.c_void_p]
        lib.sbffi_hub_open_callback.restype = c.c_uint64
        lib.sbffi_hub_send.argtypes = [c.c_uint64, c.c_char_p, c.c_size_t]
        lib.sbffi_hub_adopt_fd.argtypes = [c.c_int32]
        lib.sbffi_hub_adopt_fd.restype = c.c_uint64
        lib.sbffi_hub_close.argtypes = [c.c_uint64]
        lib.sbffi_hub_close.restype = None
        self.session = lib.sbffi_hub_open_callback(self.deliver, None, None)
        require(self.session, "Hub open failed")
        self.request_id = 0

    def receive(self, _user, data, size):
        self.responses.put(json.loads(c.string_at(data, size)))
        return True

    def call(self, method, **params):
        self.request_id += 1
        data = json.dumps(dict(jsonrpc="2.0", id=self.request_id, method=method,
                               params=params)).encode()
        require(self.lib.sbffi_hub_send(self.session, data, len(data)) == 1, method)
        result = self.responses.get(timeout=20)
        require(result.get("id") == self.request_id and "result" in result,
                f"Hub call failed: {method}")
        return result["result"]


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def send_ip(host, proto, dest, segment):
    addresses = socket.inet_aton("172.19.0.3") + socket.inet_aton(dest)
    header = struct.pack("!BBHHHBBH", 69, 0, len(segment) + 20, 1, 0, 64, proto, 0)
    ip_sum = checksum(header + addresses)
    offset = 16 if proto == 6 else 6
    check = checksum(addresses + struct.pack("!HH", proto, len(segment)) + segment)
    packet = (header[:10] + struct.pack("!H", ip_sum) + addresses + segment[:offset]
              + struct.pack("!H", check) + segment[offset + 2:])
    require(host.send(packet) == len(packet), "short TUN write")


def dns_failures(host, sink):
    # Two local rule failures and two upstream timeouts. Count actual
    # upstream datagrams separately so retries cannot hide in the logs.
    for i, name in enumerate((b"drop", b"drop", b"late", b"late"), 1):
        query = (struct.pack("!6H", i, 256, 1, 0, 0, 0) + b"\4" + name
                 + b"\4test\0\0\1\0\1")
        send_ip(host, 17, "172.19.0.2",
                struct.pack("!4H", 21000 + i, 53, len(query) + 8, 0) + query)
        reply = host.recv(65535)
        require(reply[9] == 17 and reply[28:30] == query[:2]
                and reply[31] & 15 == 2, "expected matching DNS SERVFAIL")
    packets = 0
    while select.select([sink], [], [], 0)[0]:
        sink.recv(65535)
        packets += 1
    require(packets == 2, f"expected two upstream attempts, got {packets}")
    return packets


def flow(host, listener, stack, source, window, uploads):
    def send(seq, ack, flags, payload=b"", win=65535):
        header = struct.pack("!HHIIBBHHH", source, listener.getsockname()[1], seq,
                             ack & 0xffffffff, 80, flags, win, 0, 0)
        send_ip(host, 6, "127.0.0.1", header + payload)

    def receive():
        packet = host.recv(65535)
        require(packet[9] == 6 and int.from_bytes(packet[22:24], "big") == source,
                "unexpected TUN packet")
        require(not packet[33] & 5, "unexpected FIN or RST")
        return (int.from_bytes(packet[24:28], "big"), packet[33],
                packet[20 + (packet[32] >> 4) * 4:])

    send(1000, 0, 2)
    syn, flags, _ = receive()
    require(flags & 18 == 18, "expected SYN-ACK")
    ack = syn + 1
    send(1001, ack, 24, b"hello")
    peer = stack.enter_context(listener.accept()[0])
    peer.settimeout(8)
    require(peer.recv(5, socket.MSG_WAITALL) == b"hello", "handshake failed")
    seq = 1006
    for _ in range(uploads):
        data = b"x" * 1400
        send(seq, ack, 24, data)
        require(peer.recv(len(data), socket.MSG_WAITALL) == data, "short upload")
        seq += len(data)
        while select.select([host], [], [], 0)[0]:
            require(not receive()[2], "unexpected download")
    peer.sendall(b"world")
    while True:
        start, _, data = receive()
        if data:
            break
    require(start == (ack & 0xffffffff) and data == b"world", "bad echo")
    ack += len(data)
    if not window:
        send(seq, ack, 16)
        return None

    # Establish a positive RTT before advertising a sub-MSS window on
    # just the final connection. Other connections are entirely idle.
    time.sleep(0.01)
    send(seq, ack, 16, win=window)
    time.sleep(0.01)
    peer.sendall(b"y" * 2048)
    first = 0
    remaining = 2048
    deadline = time.monotonic() + 1
    while remaining:
        if not select.select([host], [], [], max(0, deadline - time.monotonic()))[0]:
            require(not first, "partial download stalled")
            return 0
        start, _, data = receive()
        if not data:
            continue
        require(start == (ack & 0xffffffff) and data == b"y" * len(data), "bad sequence")
        if not first:
            first = len(data)
            require(first <= window, "peer window exceeded")
        ack += len(data)
        remaining -= len(data)
        send(seq, ack, 16)
    require(remaining == 0, "extra data")
    return first


def hy2_tls():
    # A one-run localhost identity. The client trusts this exact test cert.
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder) / "cert", Path(folder) / "key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-addext", "subjectAltName=DNS:localhost",
            "-addext", "basicConstraints=critical,CA:FALSE", "-addext",
            "extendedKeyUsage=serverAuth", "-keyout", key, "-out", cert,
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        client = dict(enabled=True, server_name="localhost",
                      certificate=cert.read_text().splitlines())
        return dict(client, key=key.read_text().splitlines()), client


def config_for(protocol, port):
    config = {
        "log": {"level": "error"},
        "inbounds": [{"type": "tun", "tag": "tun-in", "stack": "go",
                      "address": ["172.19.0.1/24"], "mtu": 1500, "dns_mode": "hijack"}],
        "dns": {"servers": [{"type": "udp", "tag": "lab", "server": "127.0.0.1",
                             "server_port": port}], "timeout": "150ms", "final": "lab",
                "rules": [{"domain": "drop.test", "action": "reject", "method": "drop"}]},
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }
    if protocol != "direct":
        kind = socket.SOCK_DGRAM if protocol == "hysteria2" else socket.SOCK_STREAM
        with socket.socket(type=kind) as reserve:
            reserve.bind(("127.0.0.1", 0))
            proxy = reserve.getsockname()[1]
        identity = str(uuid.uuid4())
        config["inbounds"].append(dict(type=protocol, tag="local-in", listen="127.0.0.1",
                                        listen_port=proxy, users=[dict(uuid=identity)]))
        outbound = dict(type=protocol, tag="local-out", server="127.0.0.1",
                        server_port=proxy, uuid=identity)
        if protocol == "vmess":
            outbound["security"] = "aes-128-gcm"
        if protocol == "hysteria2":
            server_tls, client_tls = hy2_tls()
            config["inbounds"][-1].update(up_mbps=100, down_mbps=100, tls=server_tls,
                                          users=[dict(name="loop", password=identity)])
            del outbound["uuid"]
            outbound.update(up_mbps=100, down_mbps=100, password=identity, tls=client_tls)
        config["outbounds"].append(outbound)
        config["route"]["rules"] = [dict(inbound="tun-in", action="route", outbound="local-out")]
    return config


def run(args, stack):
    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(30)
    sink = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    sink.bind(("127.0.0.1", 0))
    host, tun = socket.socketpair(type=socket.SOCK_DGRAM)
    stack.enter_context(host)
    stack.enter_context(tun)
    host.settimeout(8)
    hub = Hub(args.library)
    stack.callback(hub.lib.sbffi_hub_close, hub.session)
    config = config_for(args.protocol, sink.getsockname()[1])
    service = hub.call("service.create", config=json.dumps(config), platform="none")["service"]
    stack.callback(hub.call, "service.destroy", service=service)
    fd = hub.lib.sbffi_hub_adopt_fd(tun.detach())
    require(fd, "fd adoption failed")
    hub.call("tun.adoptFd", service=service, tag="tun-in", fd_handle=fd)
    hub.call("service.start", service=service)
    stack.callback(hub.call, "service.stop", service=service)

    def status():
        return json.loads(hub.call("service.status", service=service))

    attempts = dns_failures(host, sink)
    first = None
    for i in range(args.flows):
        first = flow(host, listener, stack, 31000 + i,
                     args.window if i == args.flows - 1 else 0, args.uploads if not i else 0)
    time.sleep(0.5)
    before = status()
    details = json.loads(hub.call("service.connections", service=service))
    require(before["connections"] == len(details), "status count disagrees with snapshot")
    require(len(details) >= args.flows, "lost active connections")
    print(f"Ready pid={os.getpid()} active={len(details)} first={first}", flush=True)
    if args.threads:
        import idle_threads
        thread_start = idle_threads.snapshot()
    loads = 0
    stamp = None
    cpu0, start = time.process_time(), time.monotonic()
    for tick in range(args.seconds):
        if args.poll == "ledger":
            hub.call("service.connections", service=service)
            loads += 1
        elif args.poll == "changed":
            current = status()
            key = tuple(current[field] for field in (
                "generation", "connection_revision", "traffic_up", "traffic_down"))
            if key != stamp:
                hub.call("service.connections", service=service)
                loads += 1
                stamp = key
        elif args.poll != "none":
            status()
        if args.poll == "all":
            for method in ("service.memoryStats", "service.connections", "ui.dnsCache"):
                hub.call(method, service=service)
        time.sleep(max(0, start + tick + 1 - time.monotonic()))
    cpu = time.process_time() - cpu0
    wall = time.monotonic() - start
    if args.threads:
        idle_threads.report(thread_start, idle_threads.snapshot(), wall)
    after = status()
    pending = bool(select.select([host, sink], [], [], 0)[0])
    delta = {k: after[k] - before[k] for k in ("traffic_up", "traffic_down")}
    print(json.dumps(dict(uploads=args.uploads, build=args.library.stem, protocol=args.protocol, flows=args.flows,
                          window=args.window, first=first, poll=args.poll, dns_attempts=attempts,
                          active=after["connections"], wall_s=round(wall, 3), cpu_s=round(cpu, 6),
                          pending=pending, ledger_reads=loads, **delta)), flush=True)
    require(wall >= args.seconds, "short measurement")
    require(not any(delta.values()) and not pending, "unexpected traffic during idle window")
    require(after["connections"] == len(details), "connection count changed while idle")
    require(args.baseline or first != 0, "window stalled")
    require(args.baseline or args.seconds < 300 or cpu < 10 * args.seconds / 300,
            "idle CPU budget exceeded")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--protocol", choices=["direct", "vless", "vmess", "hysteria2"], default="direct")
    parser.add_argument("--flows", type=int, default=1)
    parser.add_argument("--uploads", type=int, default=0, help="1400-byte packets on first flow")
    parser.add_argument("--window", type=int, default=128)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--threads", action="store_true", help="per-thread CPU (macOS only)")
    parser.add_argument("--poll", choices=["none", "status", "all", "ledger", "changed"], default="status")
    parser.add_argument("--baseline", action="store_true", help="measure even if stalled or hot")
    options = parser.parse_args()
    require(0 <= options.flows <= 1000 and 1 <= options.window <= 65535
            and 0 <= options.uploads <= 100000 and options.seconds > 0, "invalid arguments")
    with ExitStack() as resources:
        run(options, resources)
