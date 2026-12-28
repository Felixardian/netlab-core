#!/usr/bin/env python3
"""Summarize `resource sample` lines from a log file (docs/perf-c-measurement.md).

Usage: summarize.py LOG [LOG...]
Each log = one scenario run. First sample line is baseline, skipped.
Prints per-run: n, rss steady (median of last third)/peak, anon steady,
cpu_pct median/peak, ctx_sw/min median, conns peak, threads first/last,
delta cpu_s, delta down_mb, cpu cost per MB. With >=2 logs also prints
median-of-runs. Threshold flags per doc are reported, not conclusions.
"""
import re
import statistics
import sys

FIELDS = ["rss_mb", "anon_mb", "cpu_pct", "cpu_s", "threads", "conns",
          "up_mb", "down_mb", "ctx_sw", "uptime_s"]
LINE = re.compile(r"resource sample ((?:\w+=[\d.]+ ?)+)")


def parse(path):
    rows = []
    with open(path, errors="replace") as f:
        for line in f:
            m = LINE.search(line)
            if not m:
                continue
            row = {}
            for kv in m.group(1).split():
                k, _, v = kv.partition("=")
                if k in FIELDS:
                    row[k] = float(v)
            if len(row) == len(FIELDS):
                rows.append(row)
    return rows[1:]  # drop baseline


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def summarize(path):
    rows = parse(path)
    if not rows:
        print(f"{path}: no resource sample lines")
        return None
    third = rows[len(rows) * 2 // 3:] or rows
    d_cpu = rows[-1]["cpu_s"] - rows[0]["cpu_s"]
    d_down = rows[-1]["down_mb"] - rows[0]["down_mb"]
    s = {
        "n": len(rows),
        "rss_steady": med([r["rss_mb"] for r in third]),
        "rss_peak": max(r["rss_mb"] for r in rows),
        "anon_steady": med([r["anon_mb"] for r in third]),
        "cpu_med": med([r["cpu_pct"] for r in rows]),
        "cpu_peak": max(r["cpu_pct"] for r in rows),
        "ctx_med": med([r["ctx_sw"] for r in rows]),
        "conns_peak": max(r["conns"] for r in rows),
        "threads_first": rows[0]["threads"],
        "threads_last": rows[-1]["threads"],
        "d_cpu_s": d_cpu,
        "d_down_mb": d_down,
        "cpu_per_mb": d_cpu / d_down if d_down > 0 else float("nan"),
    }
    print(f"{path}: n={s['n']} rss_steady={s['rss_steady']:.1f} "
          f"rss_peak={s['rss_peak']:.1f} anon_steady={s['anon_steady']:.1f} "
          f"cpu_med={s['cpu_med']:.2f} cpu_peak={s['cpu_peak']:.1f} "
          f"ctx_sw_med={s['ctx_med']:.0f} conns_peak={s['conns_peak']:.0f} "
          f"threads={s['threads_first']:.0f}->{s['threads_last']:.0f} "
          f"d_cpu_s={d_cpu:.1f} d_down_mb={d_down:.1f} "
          f"cpu_per_mb={s['cpu_per_mb']:.4f}")
    if s["cpu_med"] > 3:
        print("  flag: cpu median >3% (idle threshold, investigate)")
    if s["ctx_med"] > 6000:
        print("  flag: ctx_sw median >6000/min (wakeup proxy threshold)")
    return s


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    runs = [s for s in (summarize(p) for p in sys.argv[1:]) if s]
    if len(runs) >= 2:
        keys = ["rss_steady", "rss_peak", "cpu_med", "ctx_med", "cpu_per_mb"]
        print("median-of-runs: " + " ".join(
            f"{k}={med([r[k] for r in runs]):.3f}" for k in keys))
    return 0


if __name__ == "__main__":
    sys.exit(main())
