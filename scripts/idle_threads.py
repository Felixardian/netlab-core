"""Two-point CPU measurement for our own macOS FFI test process (libproc)."""
import ctypes as c
import json
import os
import sys


def snapshot():
    if sys.platform != 'darwin':
        raise RuntimeError('--threads needs macOS libproc')
    pidinfo = c.CDLL('/usr/lib/libproc.dylib', use_errno=True).proc_pidinfo
    pidinfo.argtypes = [c.c_int, c.c_int, c.c_uint64, c.c_void_p, c.c_int]
    pidinfo.restype = c.c_int
    # sys/proc_info.h: PROC_PIDLISTTHREADS / PROC_PIDTHREADINFO.
    ids = (c.c_uint64 * 4096)()
    n = pidinfo(os.getpid(), 6, 0, ids, c.sizeof(ids))
    if n <= 0 or n >= c.sizeof(ids):
        raise RuntimeError('cannot enumerate process threads completely')

    class Info(c.Structure):
        _fields_ = [('user', c.c_uint64), ('system', c.c_uint64),
                    ('state', c.c_int32 * 8), ('name', c.c_char * 64)]

    result = {}
    for tid in ids[:n // c.sizeof(c.c_uint64)]:
        info = Info()
        if pidinfo(os.getpid(), 5, tid, c.byref(info), c.sizeof(info)) == c.sizeof(info):
            result[tid] = (info.name.decode(errors='replace') or 'unnamed', info.user + info.system)
    if not result:
        raise RuntimeError('no readable threads')
    return result


def report(before, after, wall):
    rows = []
    for tid in sorted(before.keys() & after.keys()):
        name, clock = after[tid]
        delta = clock - before[tid][1]
        if delta >= 0:
            rows.append(dict(tid=tid, name=name, cpu_ns=delta,
                             cpu_pct=round(delta / (wall * 10_000_000), 7)))
    print(json.dumps(dict(threads=rows, born=len(after.keys() - before.keys()),
                          exited=len(before.keys() - after.keys()))), flush=True)
