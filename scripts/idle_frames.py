"""Symbol-only same-process macOS diagnostics for idle_socketpair.py."""
import bisect
import collections
import ctypes as c
import json
import re
import subprocess
import shutil
import threading


class Trace(c.Structure):
    _fields_ = [("tid", c.c_uint64), ("runnable", c.c_uint64),
                ("offsets", c.c_uint64 * 32), ("top", c.c_char * 80)]


class Sampler(threading.Thread):
    def __init__(self, helper, library):
        super().__init__(daemon=True)
        self.stop_event = threading.Event()
        self.counts = collections.defaultdict(collections.Counter)
        self.collect = c.CDLL(str(helper.resolve())).collect_traces
        self.collect.argtypes = [c.POINTER(Trace), c.c_int, c.c_void_p]
        self.collect.restype = c.c_int
        self.fn = c.CDLL(str(library.resolve())).sbffi_hub_send
        self.library = library
        self.failed = False

    def run(self):
        data = (Trace * 256)()
        while not self.stop_event.wait(.019):
            n = self.collect(data, len(data), self.fn)
            if n < 0 or n >= len(data):
                self.failed = True
                return
            for r in data[:n]:
                self.counts[r.tid][(r.runnable, r.top, tuple(v for v in r.offsets if v))] += 1

    def finish(self):
        self.stop_event.set()
        self.join()
        if self.failed or not self.counts:
            raise RuntimeError("thread sampling unavailable or incomplete")
        nm = subprocess.check_output(["nm", "-n", str(self.library)], text=True)
        symbols = sorted((int(a, 16), b) for a, b in
                         re.findall(r"^([a-fA-F0-9]+) [tT] (\S+)", nm, re.M))
        if not symbols:
            raise RuntimeError("need unstripped library")
        addresses, names = zip(*symbols)
        selected = {bisect.bisect_right(addresses, addr) - 1
                    for rows in self.counts.values() for _, _, offsets in rows for addr in offsets}
        labels = {i: names[i] for i in sorted(selected) if i >= 0}
        if labels and shutil.which("rustfilt"):
            raw = "\n".join(labels.values()) + "\n"
            pretty = subprocess.check_output(["rustfilt"], input=raw, text=True)
            labels = dict(zip(labels, pretty.splitlines()))
        for tid, rows in self.counts.items():
            totals = collections.Counter()
            running = collections.Counter()
            functions = collections.Counter()
            for (runnable, top, offsets), n in rows.items():
                frames = [top.decode("ascii", errors="replace")] if top else []
                for addr in offsets:
                    i = bisect.bisect_right(addresses, addr) - 1
                    if i >= 0:
                        frames.append(labels[i][:210])
                key = tuple(frames[:8]) or ("unresolved",)
                totals[key] += n
                if runnable:
                    running[key] += n
                    # Innermost domain-specific frame, if a frame was resolved.
                    focus = next((f for f in frames if re.search(
                        r"\b(tunnel|netstack|dns|engine|group|singbox_ffi)::", f)), None)
                    if focus:
                        functions[focus] += n
            print(json.dumps(dict(trace_tid=tid, samples=sum(totals.values()),
                                  stacks=totals.most_common(4), runnable=sum(running.values()),
                                  runnable_stacks=running.most_common(5),
                                  domain_frames=functions.most_common(8))))
