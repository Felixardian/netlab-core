//! Interactive VPN authentication challenges (official
//! reF1nd: `adapter/vpn.go` VPNAuthChallenge /
//! VPNAuthEndpoint, `daemon/started_service_vpn.go`).
//!
//! A VPN client endpoint that cannot authenticate from its
//! configuration alone (missing credentials, a server form
//! with fields the config does not fill, an OpenVPN
//! static/dynamic challenge, rejected credentials) publishes
//! one pending challenge through its [`AuthChallengeBroker`]
//! and suspends its connect attempt until the daemon api
//! submits a response (`SubmitVPNAuthResponse` and the
//! legacy openconnect/openvpn variants) or cancels it
//! (`CancelVPNAuthChallenge`). While a challenge is pending
//! the endpoint status state is `auth-pending`
//! (`adapter.VPNStateAuthPending`).

use common::{msg, CoreError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// Field kinds (constant.VPNFieldKind*).
pub const FIELD_KIND_TEXT: &str = "text";
pub const FIELD_KIND_PASSWORD: &str = "password";
pub const FIELD_KIND_SELECT: &str = "select";

/// Well-known submission keys (constant.VPNField*).
pub const FIELD_USERNAME: &str = "username";
pub const FIELD_PASSWORD: &str = "password";
pub const FIELD_SECRET: &str = "secret";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnAuthFormChoice {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnAuthFormField {
    pub submission_key: String,
    pub name: String,
    pub label: String,
    /// text | password | select
    pub kind: String,
    pub value: String,
    pub options: Vec<VpnAuthFormChoice>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnAuthForm {
    pub fields: Vec<VpnAuthFormField>,
}

/// Browser (SAML/SSO) challenge request
/// (adapter.VPNBrowserRequest). This kernel's openconnect
/// client does not originate browser challenges yet (SAML
/// stays an explicit start error); the shape is carried so
/// the api surface round-trips it and a browser response to
/// a form challenge is rejected explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnBrowserRequest {
    pub url: String,
    pub cache_id: String,
    pub callback_prefixes: Vec<String>,
    pub cookie_final_url: String,
    pub cookie_names: Vec<String>,
    pub cookie_early_names: Vec<String>,
    pub header_required: Vec<String>,
    pub header_alternatives: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnAuthChallenge {
    pub id: String,
    pub banner: String,
    pub message: String,
    /// Previous attempt's error (openvpn previousError).
    pub error: String,
    pub username: String,
    /// Unix seconds; 0 = no deadline.
    pub deadline: i64,
    pub form: Option<VpnAuthForm>,
    pub open_url: String,
    pub browser: Option<VpnBrowserRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnBrowserResult {
    pub final_url: String,
    pub cookies: Vec<(String, String)>,
    pub headers: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnAuthResponse {
    pub form: Option<HashMap<String, String>>,
    pub browser: Option<VpnBrowserResult>,
}

impl VpnAuthResponse {
    pub fn form(values: HashMap<String, String>) -> Self {
        Self {
            form: Some(values),
            browser: None,
        }
    }
    pub fn value(&self, key: &str) -> &str {
        self.form
            .as_ref()
            .and_then(|values| values.get(key))
            .map(String::as_str)
            .unwrap_or_default()
    }
}

/// No pending challenge (or the id does not match the
/// pending one): daemon maps this to gRPC
/// FailedPrecondition with the official message
/// (adapter.ErrNoPendingVPNAuthChallenge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoPendingChallenge;

impl std::fmt::Display for NoPendingChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no pending VPN authentication challenge")
    }
}

struct Pending {
    /// Unique per-request token: cleanup only ever removes
    /// the pending entry this request published, never a
    /// newer challenge that replaced it (challenge ids are
    /// caller-visible and may repeat).
    token: u64,
    challenge: VpnAuthChallenge,
    reply: oneshot::Sender<Result<VpnAuthResponse, CoreError>>,
}

/// RAII cleanup for a published challenge: if the waiting
/// `request` future is dropped (task abort / cancellation)
/// before complete/cancel/deadline resolves it, the pending
/// slot is cleared instead of leaking a stale challenge
/// that blocks every later request. Conditional on the
/// request token, so dropping an old guard after a newer
/// challenge was published cannot clear the new one.
struct PendingGuard<'a> {
    broker: &'a AuthChallengeBroker,
    token: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.broker.clear_pending_if(self.token);
    }
}

/// One endpoint's pending-challenge slot. The connect task
/// owns `request`; the api service owns `complete`/`cancel`
/// and reads `pending` for the status streams.
#[derive(Default)]
pub struct AuthChallengeBroker {
    pending: Mutex<Option<Pending>>,
    next_id: Mutex<u64>,
}

impl AuthChallengeBroker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Allocate a challenge id unique within this broker.
    pub fn next_challenge_id(&self) -> String {
        let mut next = self.next_id.lock().unwrap();
        *next += 1;
        format!("challenge-{}", *next)
    }

    pub fn pending(&self) -> Option<VpnAuthChallenge> {
        self.pending
            .lock()
            .unwrap()
            .as_ref()
            .map(|pending| pending.challenge.clone())
    }

    pub fn has_pending(&self) -> bool {
        self.pending.lock().unwrap().is_some()
    }

    /// Publish `challenge` as pending and wait for the api
    /// response. Cancellation and deadline expiry resolve
    /// with an explicit error; the pending slot is cleared
    /// in every outcome. A second concurrent request
    /// replaces nothing: it errors explicitly (one connect
    /// attempt owns the slot).
    pub async fn request(
        &self,
        mut challenge: VpnAuthChallenge,
    ) -> Result<VpnAuthResponse, CoreError> {
        if challenge.id.is_empty() {
            challenge.id = self.next_challenge_id();
        }
        // Capture the deadline from this challenge before
        // publishing: re-reading the slot afterwards could
        // observe a newer challenge if this one completed
        // and was replaced in between.
        let deadline = challenge.deadline;
        let token = {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            *next
        };
        let (reply, wait) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.is_some() {
                return Err(msg(
                    "VPN authentication challenge already pending for this endpoint",
                ));
            }
            *pending = Some(Pending {
                token,
                challenge,
                reply,
            });
        }
        let _guard = PendingGuard {
            broker: self,
            token,
        };
        let result = if deadline > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let remaining = (deadline - now).max(0) as u64;
            match tokio::time::timeout(std::time::Duration::from_secs(remaining), wait).await {
                Ok(result) => result,
                Err(_) => {
                    self.clear_pending_if(token);
                    return Err(msg("VPN authentication challenge timed out"));
                }
            }
        } else {
            wait.await
        };
        match result {
            Ok(result) => result,
            Err(_) => Err(msg("VPN authentication challenge cancelled")),
        }
    }

    fn clear_pending_if(&self, token: u64) {
        let mut slot = self.pending.lock().unwrap();
        if slot.as_ref().is_some_and(|pending| pending.token == token) {
            *slot = None;
        }
    }

    /// Submit a response (daemon CompleteAuthChallenge).
    pub fn complete(
        &self,
        challenge_id: &str,
        response: VpnAuthResponse,
    ) -> Result<(), NoPendingChallenge> {
        let pending = {
            let mut slot = self.pending.lock().unwrap();
            match slot.as_ref() {
                Some(pending) if pending.challenge.id == challenge_id => slot.take(),
                _ => None,
            }
        };
        match pending {
            Some(pending) => {
                let _ = pending.reply.send(Ok(response));
                Ok(())
            }
            None => Err(NoPendingChallenge),
        }
    }

    /// Cancel the pending challenge (daemon
    /// CancelAuthChallenge); the waiting connect attempt
    /// fails with a cancellation error.
    pub fn cancel(&self, challenge_id: &str) -> Result<(), NoPendingChallenge> {
        let pending = {
            let mut slot = self.pending.lock().unwrap();
            match slot.as_ref() {
                Some(pending) if pending.challenge.id == challenge_id => slot.take(),
                _ => None,
            }
        };
        match pending {
            Some(pending) => {
                let _ = pending
                    .reply
                    .send(Err(msg("VPN authentication challenge cancelled")));
                Ok(())
            }
            None => Err(NoPendingChallenge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form_challenge() -> VpnAuthChallenge {
        VpnAuthChallenge {
            message: "credentials required".into(),
            form: Some(VpnAuthForm {
                fields: vec![VpnAuthFormField {
                    submission_key: FIELD_USERNAME.into(),
                    name: FIELD_USERNAME.into(),
                    kind: FIELD_KIND_TEXT.into(),
                    ..Default::default()
                }],
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn complete_resolves_waiter_and_clears_pending() {
        let broker = AuthChallengeBroker::new();
        let waiter = {
            let broker = broker.clone();
            tokio::spawn(async move { broker.request(form_challenge()).await })
        };
        // Wait until published.
        let pending = loop {
            if let Some(pending) = broker.pending() {
                break pending;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(pending.message, "credentials required");
        // Wrong id is no-pending, slot stays.
        assert_eq!(
            broker.complete("nope", VpnAuthResponse::default()),
            Err(NoPendingChallenge)
        );
        assert!(broker.has_pending());
        let mut values = HashMap::new();
        values.insert(FIELD_USERNAME.to_string(), "alice".to_string());
        broker
            .complete(&pending.id, VpnAuthResponse::form(values))
            .unwrap();
        let response = waiter.await.unwrap().unwrap();
        assert_eq!(response.value(FIELD_USERNAME), "alice");
        assert!(!broker.has_pending());
        // Second submit: no pending challenge.
        assert_eq!(
            broker.complete(&pending.id, VpnAuthResponse::default()),
            Err(NoPendingChallenge)
        );
    }

    #[tokio::test]
    async fn cancel_fails_waiter() {
        let broker = AuthChallengeBroker::new();
        let waiter = {
            let broker = broker.clone();
            tokio::spawn(async move { broker.request(form_challenge()).await })
        };
        let pending = loop {
            if let Some(pending) = broker.pending() {
                break pending;
            }
            tokio::task::yield_now().await;
        };
        broker.cancel(&pending.id).unwrap();
        let error = waiter.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("cancelled"), "{error}");
        assert_eq!(broker.cancel(&pending.id), Err(NoPendingChallenge));
    }

    #[tokio::test]
    async fn aborted_waiter_clears_pending() {
        // Dropping/aborting the request future must not leak
        // the pending slot: a later request can publish.
        let broker = AuthChallengeBroker::new();
        let waiter = {
            let broker = broker.clone();
            tokio::spawn(async move { broker.request(form_challenge()).await })
        };
        while !broker.has_pending() {
            tokio::task::yield_now().await;
        }
        waiter.abort();
        let _ = waiter.await;
        assert!(!broker.has_pending());
        // Slot is usable again.
        let waiter = {
            let broker = broker.clone();
            tokio::spawn(async move { broker.request(form_challenge()).await })
        };
        let pending = loop {
            if let Some(pending) = broker.pending() {
                break pending;
            }
            tokio::task::yield_now().await;
        };
        broker
            .complete(&pending.id, VpnAuthResponse::default())
            .unwrap();
        waiter.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stale_guard_does_not_clear_newer_challenge() {
        // Old challenge completes, a new one is published,
        // then the old request's guard drops (timeout/abort
        // interleave): the new challenge must survive.
        let broker = AuthChallengeBroker::new();
        let (reply, _wait) = oneshot::channel();
        *broker.pending.lock().unwrap() = Some(Pending {
            token: 1,
            challenge: form_challenge(),
            reply,
        });
        let guard = PendingGuard {
            broker: &broker,
            token: 1,
        };
        // Old entry taken (complete), newer published.
        broker.pending.lock().unwrap().take();
        let (reply, _wait) = oneshot::channel();
        let mut newer = form_challenge();
        newer.id = "challenge-new".into();
        *broker.pending.lock().unwrap() = Some(Pending {
            token: 2,
            challenge: newer,
            reply,
        });
        drop(guard);
        assert_eq!(
            broker.pending().map(|pending| pending.id),
            Some("challenge-new".to_string())
        );
        // Conditional clear with the matching token works.
        broker.clear_pending_if(2);
        assert!(!broker.has_pending());
    }

    #[tokio::test]
    async fn deadline_expires() {
        let broker = AuthChallengeBroker::new();
        let mut challenge = form_challenge();
        challenge.deadline = 1; // long past
        let error = broker.request(challenge).await.unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
        assert!(!broker.has_pending());
    }
}
