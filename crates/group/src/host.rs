//! Host contract for the group domain (Phase 3d).
//!
//! The primitive-typed half (leaf dial, logging, scope,
//! member network support) is `adapter::GroupContext`;
//! this trait adds the queries that are typed in
//! configuration types — outbound kind clones, provider
//! configuration, http-client resolution, the cache_file
//! subscription record, and the dynamic-node
//! registry/factory. It is typed here because the group
//! crate already carries the transitional option
//! dependency and adapter must not depend on option
//! (Phase 1b; same split as the dns crate's conditions
//! matcher). The engine implements it and injects itself
//! weakly at assembly; the group domain never depends on
//! the engine and never holds its state.
//!
//! Provider dynamic nodes are the load-bearing part:
//! parsed `common::Outbound`/`common::Endpoint` bodies
//! are transient configuration values inside one update;
//! they are never stored in this crate. The engine's
//! [`DynamicNodeFactory`] builds each node into a
//! [`PreparedDynamicNode`] (tag + unchanged-detection
//! fingerprint + dependency tags, body opaque) and owns
//! the installed registry the dial path reads. An update
//! applies inside one [`DynamicNodeRegistry`] session so
//! the registry locks are held across the whole
//! per-node apply, exactly as the former dynamic-map
//! locks were.

use adapter::BoxFuture;
use common::CoreError;
use common::{Endpoint, Outbound, OutboundKind, Provider, ProviderKind};
use std::any::Any;

/// One provider node built by the engine factory, ready
/// to install into the dynamic registry. The body is
/// opaque to this crate: only the engine registry
/// downcasts it back to the outbound/endpoint it built.
/// Dropping a prepared node without installing it (whole
/// update rejected, per-node conflict, unchanged node)
/// discards the body, as the former code dropped the
/// parsed node.
pub struct PreparedDynamicNode {
    tag: String,
    fingerprint: String,
    dependencies: Vec<String>,
    body: Box<dyn Any + Send + Sync>,
}

impl PreparedDynamicNode {
    /// Build a prepared node. Engine-factory side: the
    /// fingerprint is the unchanged-detection identity
    /// (the parsed options' Debug form, as before) and
    /// `dependencies` are the node's detour + group
    /// member tags for UpdateNodes validation.
    pub fn new(
        tag: String,
        fingerprint: String,
        dependencies: Vec<String>,
        body: impl Any + Send + Sync,
    ) -> Self {
        Self {
            tag,
            fingerprint,
            dependencies,
            body: Box::new(body),
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn dependencies(&self) -> &[String] {
        &self.dependencies
    }

    /// Recover the built body (engine registry side).
    pub fn downcast<T: Any>(self) -> Option<T> {
        self.body.downcast::<T>().ok().map(|body| *body)
    }
}

/// One provider update's view of the engine-owned
/// dynamic registry, with the registry locks held for
/// the whole session (the former apply held the dynamic
/// outbound/endpoint map locks across validation,
/// per-node install/remove, and session-pool eviction).
/// Static-config queries answer from the engine's
/// immutable options.
pub trait DynamicNodeRegistry {
    /// A provider-dynamic outbound with this tag is
    /// installed.
    fn contains_outbound(&self, tag: &str) -> bool;
    /// A provider-dynamic endpoint with this tag is
    /// installed.
    fn contains_endpoint(&self, tag: &str) -> bool;
    /// Unchanged-detection fingerprint of the installed
    /// dynamic outbound, if any.
    fn outbound_fingerprint(&self, tag: &str) -> Option<String>;
    /// Unchanged-detection fingerprint of the installed
    /// dynamic endpoint, if any.
    fn endpoint_fingerprint(&self, tag: &str) -> Option<String>;
    fn endpoint_state_directory(&self, _tag: &str) -> Option<String> {
        None
    }
    /// A static (configured) outbound with this tag
    /// exists.
    fn static_outbound_exists(&self, tag: &str) -> bool;
    /// A static (configured) endpoint with this tag
    /// exists.
    fn static_endpoint_exists(&self, tag: &str) -> bool;
    /// Dependency existence (UpdateNodes visit): the
    /// implicit Compatible outbound, a static
    /// outbound/endpoint, or an installed dynamic node.
    fn node_exists(&self, tag: &str) -> bool;
    /// Install a prepared outbound, replacing any
    /// installed node with its tag.
    fn install_outbound(&mut self, node: PreparedDynamicNode);
    /// Install a prepared endpoint, replacing any
    /// installed node with its tag; true when an existing
    /// endpoint was replaced (its running node restarts
    /// on next dial).
    fn install_endpoint(&mut self, node: PreparedDynamicNode) -> bool;
    /// Remove an installed dynamic outbound; true when
    /// one was present.
    fn remove_outbound(&mut self, tag: &str) -> bool;
    /// Remove an installed dynamic endpoint; true when
    /// one was present (its running node is dropped on
    /// next use).
    fn remove_endpoint(&mut self, tag: &str) -> bool;
    /// Drop tag-keyed session pools (anytls/mux/http) for
    /// changed node definitions so sessions dialed via
    /// the old server/detour are not reused.
    fn evict_session_pools(&self, tags: &[String]);
}

/// One provider update applied against the dynamic
/// registry (see [`DynamicNodeFactory::with_dynamic_registry`]).
pub type RegistryApply<'a> =
    Box<dyn FnOnce(&mut dyn DynamicNodeRegistry) -> Result<Vec<String>, CoreError> + 'a>;

/// Registry/factory build interface for provider dynamic
/// nodes, injected by the engine (composition root). The
/// factory builds parsed nodes; the registry session
/// installs them atomically under the registry locks.
pub trait DynamicNodeFactory: Send + Sync {
    /// Build one parsed provider outbound (already named
    /// by the group domain) into a prepared node.
    fn prepare_outbound(&self, node: Outbound) -> PreparedDynamicNode;
    /// Build one parsed provider endpoint (already named
    /// by the group domain) into a prepared node.
    fn prepare_endpoint(&self, endpoint: Endpoint) -> PreparedDynamicNode;
    /// Run one provider update against the dynamic
    /// registry with its locks held; the closure returns
    /// the update result (kept node tags or the
    /// aggregated per-node error), passed through
    /// unchanged.
    fn with_dynamic_registry(&self, apply: RegistryApply<'_>) -> Result<Vec<String>, CoreError>;
}

/// Narrow host contract for the group domain: the
/// adapter primitive half plus the configuration-typed
/// queries and the dynamic-node factory. The engine
/// implements it; signatures and error strings preserve
/// the former `impl Engine` behavior.
pub trait GroupHost: adapter::GroupContext + DynamicNodeFactory {
    /// Outbound kind by tag: static, provider-dynamic,
    /// implicit Compatible/direct; `None` when unknown.
    fn kind_clone(&self, tag: &str) -> Option<OutboundKind>;
    /// True when `tag` is a static or provider-dynamic
    /// endpoint.
    fn is_endpoint(&self, tag: &str) -> bool;
    /// Endpoint type name by tag (static or dynamic),
    /// for multiplex warm-up classification.
    fn endpoint_type_name(&self, tag: &str) -> Option<&'static str>;
    /// Configured providers, in order (transient clone;
    /// inline node bodies are consumed by the update
    /// path, never stored in the group domain).
    fn providers(&self) -> Vec<Provider>;
    /// One provider's configured kind by tag.
    fn provider_kind(&self, tag: &str) -> Option<ProviderKind>;
    /// route.default_domain_resolver's server tag, filled
    /// into subscription nodes' strategy-only resolvers.
    fn default_domain_resolver_server(&self) -> Option<String>;
    /// Resolve the http client for a provider fetch
    /// (download detour / named http_client).
    fn resolve_http_client(
        &self,
        reference: &Option<common::HttpClientRef>,
        download_detour: Option<&str>,
    ) -> Result<http_client::HttpTransport, CoreError>;
    /// One provider subscription GET through the resolved
    /// transport (ETag revalidation, subscription-userinfo
    /// parsing in the http-client domain).
    fn http_get<'a>(
        &'a self,
        url: &'a str,
        user_agent: Option<&'a str>,
        etag: &'a str,
        transport: &'a http_client::HttpTransport,
    ) -> BoxFuture<'a, Result<http_client::HttpResponse, CoreError>>;
    /// A cache_file is configured (provider initial_path
    /// requires one).
    fn cache_file_exists(&self) -> bool;
    /// cache_file outbound_provider record for a provider
    /// (remote.go loadCacheFile).
    fn cache_load_subscription(&self, tag: &str) -> Option<adapter::SavedBinary>;
    /// Store the cache_file outbound_provider record
    /// (remote.go saveCacheFile).
    fn cache_save_subscription(&self, tag: &str, value: &adapter::SavedBinary);
    /// A pending promotion must observe a failed write.
    fn cache_save_subscription_checked(
        &self,
        tag: &str,
        value: &adapter::SavedBinary,
    ) -> Result<(), CoreError> {
        self.cache_save_subscription(tag, value);
        if self
            .cache_load_subscription(tag)
            .is_some_and(|v| v.marshal() == value.marshal())
        {
            Ok(())
        } else {
            Err(common::msg("provider cache write failed"))
        }
    }
    /// Persist a selector selection to cache_file when
    /// present (selector.go SelectOutbound).
    fn cache_store_selected(&self, group: &str, member: &str);
    /// Host select hook (libbox selector callback).
    fn fire_select_hook(&self, group: &str, member: &str);
    /// Parse subscription content into nodes (Builder
    /// convergence B8: subscription parsing is option
    /// config parsing, injected by the engine; error text
    /// preserved).
    fn parse_subscription_nodes(&self, content: &str) -> Result<common::SubscriptionNodes, String>;
    /// Reference manager re-evaluation after a selection
    /// or provider-node change (route/reference.go).
    fn update_references(&self);
}
