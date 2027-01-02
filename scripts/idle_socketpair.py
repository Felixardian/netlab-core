"""Isolated macOS test of the service + TUN. No listener, radio, proxy or device.
Run an optional, separate burst only to exercise counters and the stack sampler.
"""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import select
import socket
import struct
import time

import idle_cpu
import idle_threads


def send(host, seq):
    query = (struct.pack("!6H", seq & 65535, 256, 1, 0, 0, 0)
             + b"\x04drop\x04test\0\0\x01\0\x01")
    idle_cpu.send_ip(host, 17, "172.19.0.2",
                     struct.pack("!4H", 21001, 53, len(query) + 8, 0) + query)
    reply = host.recv(65535)
    idle_cpu.require(reply[9] == 17 and reply[28:30] == query[:2] and
                     reply[31] & 15 == 2, "missing local DNS rejection")


def run(args, stack):
    host, tun = socket.socketpair(type=socket.SOCK_DGRAM)
    stack.enter_context(host)
    stack.enter_context(tun)
    host.settimeout(5)
    hub = idle_cpu.Hub(args.library)
    stack.callback(hub.lib.sbffi_hub_close, hub.session)
    config = idle_cpu.config_for("direct", 53)
    service = hub.call("service.create", config=json.dumps(config), platform="none")["service"]
    stack.callback(hub.call, "service.destroy", service=service)
    fd = hub.lib.sbffi_hub_adopt_fd(tun.detach())
    idle_cpu.require(fd, "failed to adopt TUN")
    hub.call("tun.adoptFd", service=service, tag="tun-in", fd_handle=fd)
    hub.call("service.start", service=service)
    stack.callback(hub.call, "service.stop", service=service)

    def snapshot():
        return json.loads(hub.call("service.status", service=service))

    send(host, 0)
    time.sleep(0.5)
    first = snapshot()
    if args.profiler:
        import idle_frames
        profile = idle_frames.Sampler(args.profiler, args.library)
        profile.start()
    threads = idle_threads.snapshot()
    start, cpu = time.monotonic(), time.process_time()
    count = 0
    print(json.dumps(dict(ready=True, mode="burst" if args.burst else ("paced" if args.pairs else "idle"),
                          seconds=args.seconds, profiled=bool(args.profiler))), flush=True)
    if args.burst:
        while time.monotonic() - start < args.seconds:
            count += 1
            send(host, count)
    elif args.pairs:
        for seq in range(1, args.pairs + 1):
            time.sleep(max(0, start + (seq - 1) * args.seconds / args.pairs - time.monotonic()))
            send(host, seq)
            count += 1
        time.sleep(max(0, start + args.seconds - time.monotonic()))
    else:
        time.sleep(args.seconds)
    used = time.process_time() - cpu
    wall = time.monotonic() - start
    idle_threads.report(threads, idle_threads.snapshot(), wall)
    if args.profiler:
        profile.finish()
    last = snapshot()
    idle_cpu.require(first["generation"] == last["generation"], "service restarted")
    idle_cpu.require(not select.select([host], [], [], 0)[0], "unexpected TUN packet")
    delta = {k: v - first["power"][k] for k, v in last.get("power", {}).items()}
    print(json.dumps(dict(wall_s=wall, cpu_s=used, cpu_pct=100*used/wall,
                          sent=count, counters=delta)), flush=True)
    if not args.baseline:
        for key in ("tun_read", "tun_written", "tun_dns_read", "tun_dns_written"):
            idle_cpu.require(delta[key] == count, "unexpected counter " + key)
        idle_cpu.require(not any(v for k, v in delta.items() if not k.startswith("tun_")),
                         "unexpected background activity")
    if not args.burst and not args.pairs and not args.profiler and args.seconds >= 3600:
        idle_cpu.require(wall >= 3600 and used < 60, "host idle threshold missed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--seconds", type=int, default=20)
    traffic = parser.add_mutually_exclusive_group()
    traffic.add_argument("--burst", action="store_true")
    traffic.add_argument("--pairs", type=int, default=0, help="evenly spaced local DNS pairs")
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--profiler", type=Path)
    options = parser.parse_args()
    if options.seconds <= 0 or options.pairs < 0:
        parser.error("invalid duration or pair count")
    with ExitStack() as resources:
        run(options, resources)
