//! Host smoke runner: loopbench [seconds-per-phase]
use std::time::Duration;

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    for conns in [1usize, 4, 8, 32] {
        let down = loopbench::run_phase(conns, true, Duration::from_millis(300), Duration::from_secs(secs));
        let up = loopbench::run_phase(conns, false, Duration::from_millis(300), Duration::from_secs(secs));
        println!("{conns:2} conn  down {down:6.2} Gbit/s  up {up:6.2} Gbit/s");
    }
}
