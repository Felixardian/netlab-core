//! TUN buffer profile (sing-tun `stack_go_profile.go`
//! values). Sunk from netstack (Builder convergence B1):
//! platform's linux TUN reader sizes its slab pool from
//! the same profile without depending on netstack.

/// Buffer profile (sing-tun `stack_go_profile.go` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferProfile {
    Compact,
    Full,
    /// Android: Full profile with a small slab pool
    /// (memory governance, see platform_default).
    Android,
    /// gVisor local stack (`stack_gvisor.go` isLocalStack:
    /// receive/send default 32KiB, max 128KiB). Used when
    /// stack=gvisor runs on the own engine (literal netstack
    /// is not portable to Rust).
    GVisor,
}

impl BufferProfile {
    /// sing-tun default: full, compact on iOS
    /// (`stack_go_profile_default.go` / `_ios.go`).
    pub fn platform_default() -> Self {
        if cfg!(target_os = "ios") {
            BufferProfile::Compact
        } else if cfg!(target_os = "android") {
            // Memory governance deviation from sing-tun
            // (Android = Full upstream): Full windows/flow
            // capacity keep throughput, but the slab pool
            // low-water drops 128 -> 16 (64KiB buffers:
            // ~8MiB resident -> ~1MiB, peak cap 32MiB ->
            // 4MiB) and idle trim arms sooner.
            BufferProfile::Android
        } else {
            BufferProfile::Full
        }
    }
    pub fn params(self) -> ProfileParams {
        // sing-tun stack_go_profile.go goCompactProfile /
        // goFullProfile, field for field.
        match self {
            BufferProfile::Compact => ProfileParams {
                receive_base: 32 << 10,
                receive_max: 256 << 10,
                transmit_max: 512 << 10,
                engine_burst_bytes: 256 << 10,
                flow_capacity: 1024,
                receive_batch_min: 4,
                read_batch: 32,
                read_buffer_idle_ms: 250,
                descriptor_blocks: 8,
                reassembly_entries: 4,
                slab_pool_low_water: 8,
                udp_nat_max: 4096,
            },
            BufferProfile::Android => ProfileParams {
                slab_pool_low_water: 16,
                read_buffer_idle_ms: 250,
                ..BufferProfile::Full.params()
            },
            BufferProfile::GVisor => ProfileParams {
                receive_base: 32 << 10,
                receive_max: 128 << 10,
                transmit_max: 128 << 10,
                ..BufferProfile::Full.params()
            },
            BufferProfile::Full => ProfileParams {
                receive_base: 64 << 10,
                receive_max: 4 << 20,
                transmit_max: 2 << 20,
                engine_burst_bytes: 1 << 20,
                flow_capacity: 16384,
                receive_batch_min: 8,
                read_batch: 64,
                read_buffer_idle_ms: 1000,
                descriptor_blocks: 32,
                reassembly_entries: 8,
                slab_pool_low_water: 128,
                udp_nat_max: 16384,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProfileParams {
    pub receive_base: u64,
    pub receive_max: u64,
    pub transmit_max: u64,
    /// Per-engine service burst budget (packet-IO batch).
    pub engine_burst_bytes: usize,
    pub flow_capacity: usize,
    pub receive_batch_min: usize,
    /// Packets drained per ingress batch.
    pub read_batch: usize,
    /// Idle time after which pooled read buffers release.
    pub read_buffer_idle_ms: u64,
    pub descriptor_blocks: u32,
    pub reassembly_entries: usize,
    /// Slab pool low-water mark kept across idle trims.
    pub slab_pool_low_water: usize,
    pub udp_nat_max: u32,
}
