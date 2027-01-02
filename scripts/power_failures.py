"""Offline regression: TUN SYNs to a direct outbound with an expired dial budget.
All destinations are synthetic. No listener or external connection required.
"""
import argparse
import json
import socket
import struct
import time
from contextlib import ExitStack
from pathlib import Path
from idle_cpu import Hub, config_for, require, send_ip


def one(host, source):
    def send(seq, ack, flags, data=b""):
        tcp = struct.pack("!HHIIBBHHH", source, 443, seq, ack & 0xffffffff,
                          80, flags, 65535, 0, 0)
        send_ip(host, 6, "192.0.2.9", tcp + data)

    send(1000, 0, 2)
    for _ in range(16):
        packet = host.recv(65535)
        peer = int.from_bytes(packet[22:24], "big")
        require(packet[9] == 6 and 30100 <= peer <= source, "unexpected response")
        if peer < source:
            # RST may have overtaken our data segment. Its own late RST is
            # unrelated to the new flow. The counter below verifies each dial.
            continue
        flags = packet[33]
        if flags & 5:
            return
        if flags & 18 == 18:
            send(1001, int.from_bytes(packet[24:28], "big") + 1, 24, b"test")
    raise RuntimeError("unclosed failure")


def run(lib, stack):
    host, tun = socket.socketpair(type=socket.SOCK_DGRAM)
    stack.enter_context(host)
    stack.enter_context(tun)
    host.settimeout(3)
    hub = Hub(lib)
    stack.callback(hub.lib.sbffi_hub_close, hub.session)
    cfg = config_for("direct", 53)
    cfg["outbounds"][0]["connect_timeout"] = "-1ms"
    sid = hub.call("service.create", config=json.dumps(cfg), platform="none")["service"]
    stack.callback(hub.call, "service.destroy", service=sid)
    fd = hub.lib.sbffi_hub_adopt_fd(tun.detach())
    require(fd, "fd adoption failed")
    hub.call("tun.adoptFd", service=sid, tag="tun-in", fd_handle=fd)
    hub.call("service.start", service=sid)
    stack.callback(hub.call, "service.stop", service=sid)

    def snapshot():
        return json.loads(hub.call("service.status", service=sid))["power"]

    first = snapshot()
    start = time.monotonic()
    for wave, delay in enumerate((0, 1.4, 2.7, .25), 1):
        time.sleep(delay)
        for i in range(30):
            one(host, 30000 + wave * 100 + i)
        now = snapshot()
        data = {k: now[k] - v for k, v in first.items()}
        expected = min(wave, 3)
        print(json.dumps(dict(wave=wave, elapsed_s=time.monotonic() - start,
                              requests=wave*30, counters=data)), flush=True)
        require(data["dial_attempts"] == data["dial_timeouts"] == expected,
                "dial attempts not bounded")
        require(data["dial_suppressed"] == wave * 30 - expected,
                "unexpected rejection count")
        require(data["circuit_opened"] == int(wave >= 3), "unexpected circuit state")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    with ExitStack() as stack:
        run(parser.parse_args().library, stack)
