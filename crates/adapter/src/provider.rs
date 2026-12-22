//! Provider membership boundary (SBR/reF1nd extension):
//! groups read provider-injected members through this trait
//! instead of depending on the provider engine directly
//! (official SBR: `protocol/group/provider_members.go`
//! `collectProviderOutbounds`).

pub trait ProviderMembers: Send + Sync {
    fn group_members(&self, group: &str) -> Vec<String>;
}
