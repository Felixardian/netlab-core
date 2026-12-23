// Periodic resource sample log (C-level measurement
// preparation, docs/perf-c-measurement.md): one INFO line
// per minute with process RSS/anon, interval CPU percent,
// thread/connection counts, cumulative traffic totals and
// the context-switch delta. Measurement only — no protocol,
// routing or window behaviour is touched.
//
// Switch decision: default ON at 60s, not gated on
// experimental.debug/observability (those need a config
// change, so a stock device package would collect nothing).
// Cost is two /proc reads and one log line per minute.
// The existing log controls are the off switch: log.level
// warn/error or log.disabled suppresses it like every other
// INFO line. Desensitized by construction: process figures,
// counts and byte totals only, no node/IP/token data.
//
// Lifecycle: spawned through runtime::spawn_scoped from
// engine start (after "sing-box started"), so engine stop
// closes the task tracker and aborts it with everything
// else; a restart spawns a fresh sampler with uptime and
// interval baselines reset. The first line is emitted
// immediately (cpu_pct/ctx_sw are 0: they are interval
// deltas and have no previous sample yet).

#[allow(unused_imports)]
use super::*;

/// Sample period. 60s keeps idle wakeups negligible (one
/// timer per minute, coalesced by the OS) while still
/// resolving minute-scale memory/CPU trends; finer detail
/// comes from adb dumpsys/top in the measurement doc, not
/// from raising this rate.
pub(crate) const RESOURCE_SAMPLE_INTERVAL: Duration = Duration::from_secs(60);

impl ServiceManager {
    /// Start the periodic resource sampler (see module
    /// docs). Called once per engine start; the task is
    /// scope-registered and dies with the engine generation.
    pub fn start_resource_sampler(self: &Arc<Self>) {
        let manager = self.clone();
        runtime::spawn_scoped(async move {
            // Host keep-alive, same as the debug HTTP accept
            // loop: connection/traffic counts read through it.
            let host = manager.host();
            let started = Instant::now();
            let mut prev_at = started;
            let mut prev_cpu_ticks = process_cpu_ticks();
            let mut prev_ctx_sw = process_context_switches();
            let mut first = true;
            let mut ticker = tokio::time::interval(RESOURCE_SAMPLE_INTERVAL);
            // After device suspend the monotonic clock the
            // interval rides on may jump; Delay drops missed
            // ticks instead of bursting catch-up lines, and
            // cpu_pct divides by the real elapsed wall time
            // of the interval either way.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let (up_bytes, down_bytes) = manager.traffic_totals();
                let cpu_ticks = process_cpu_ticks();
                let ctx_sw = process_context_switches();
                let now = Instant::now();
                manager.log_tagged(
                    LogLevel::Info,
                    "resource",
                    format_resource_sample(&ResourceSample {
                        rss_bytes: process_memory_bytes(),
                        anon_bytes: clash_memory_inuse_bytes(),
                        cpu_pct: if first {
                            0.0
                        } else {
                            cpu_percent(prev_cpu_ticks, cpu_ticks, now.duration_since(prev_at))
                        },
                        cpu_ticks,
                        threads: process_thread_count(),
                        conns: host.connection_count(),
                        up_bytes,
                        down_bytes,
                        ctx_sw_delta: if first {
                            0
                        } else {
                            ctx_sw.saturating_sub(prev_ctx_sw)
                        },
                        uptime: now.duration_since(started),
                    }),
                );
                first = false;
                prev_at = now;
                prev_cpu_ticks = cpu_ticks;
                prev_ctx_sw = ctx_sw;
                ticker.tick().await;
            }
        });
    }
}
