#![doc = include_str!("../README.md")]

mod derp_latency;
pub mod https;
pub mod stun;

pub use derp_latency::{
    Config, RegionResult, latency_map_key, measure_derp_map, measure_derp_map_with_underlay,
};
#[doc(inline)]
pub use https::measure_https_latency;
