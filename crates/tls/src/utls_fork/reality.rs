//! One binding per fresh connection. Never export a provider's private key,
//! cache a binding, or look up authentication state in a global registry.
use std::sync::Mutex;

use common::{msg, CoreError, RealityOptions, TlsOptions};
use rustls::client::netlab::SessionIdBinding;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup};

use crate::tls13::{self, RealityAuth, RealityFailure, Shape};

enum State {
    Fresh,
    Started(x25519_dalek::SharedSecret),
    Bound(SharedSecret),
    Consumed,
}

pub(crate) struct RealityBinding {
    auth: RealityAuth,
    source: NamedGroup,
    state: Mutex<State>,
}

impl std::fmt::Debug for RealityBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RealityBinding(<redacted>)")
    }
}

fn invalid_state() -> Error {
    Error::General("reality: invalid per-connection binding state".into())
}

fn tls_error(e: CoreError) -> Error {
    Error::General(e.to_string())
}

impl RealityBinding {
    pub(super) fn new(options: &RealityOptions, shape: &Shape) -> Result<Self, CoreError> {
        // The server prioritizes standalone X. Firefox explicitly derives it
        // from the hybrid, whereas Chrome and Safari send independent keys.
        let source = if shape.key_shares.contains(&29) && !shape.reuse_hybrid_classical {
            NamedGroup::X25519
        } else if shape.key_shares.contains(&4588) {
            NamedGroup::X25519MLKEM768
        } else {
            return Err(msg("reality: fingerprint has no X25519 key share"));
        };
        Ok(Self {
            auth: RealityAuth::new(options)?,
            source,
            state: Mutex::new(State::Fresh),
        })
    }

    pub(crate) fn verify(
        &self,
        certs: &[Vec<u8>],
        roots: &[Vec<u8>],
        name: &str,
        insecure: bool,
    ) -> Result<(), CoreError> {
        let state = {
            let mut slot = self
                .state
                .lock()
                .map_err(|_| msg("reality: binding unavailable"))?;
            std::mem::replace(&mut *slot, State::Consumed)
        };
        let State::Bound(key) = state else {
            return Err(msg("reality: missing session binding"));
        };
        let (verified, failure) = tls13::classify_reality_cert(&certs[0], key.secret_bytes());
        if verified {
            return Ok(());
        }
        // A trusted mask certificate is still a failed REALITY connection.
        if !insecure {
            if let Err(e) = tls13::verify_chain(&TlsOptions::default(), name, certs, roots) {
                tls13::record_reality_failure(RealityFailure::ChainInvalid);
                return Err(msg(format!(
                    "reality: verification failed [class=chain-invalid]: {e}"
                )));
            }
        }
        let class = failure.unwrap_or(RealityFailure::AuthMismatch);
        tls13::record_reality_failure(class);
        Err(msg(format!(
            "reality: verification failed [class={}]",
            class.label()
        )))
    }
}

impl SessionIdBinding for RealityBinding {
    fn start_key_exchange(
        &self,
        group: &dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        if group.name() != self.source {
            return group.start();
        }
        let mut state = self.state.lock().map_err(|_| invalid_state())?;
        if !matches!(*state, State::Fresh) {
            return Err(invalid_state());
        }
        let share =
            tls13::gen_key_share_with_x25519(self.source.into(), None).map_err(tls_error)?;
        let secret = share.x25519_secret().ok_or_else(invalid_state)?;
        *state = State::Started(self.auth.shared(secret));
        Ok(Box::new(Exchange(share)))
    }

    fn auth_payload(&self) -> Result<[u8; 16], Error> {
        Ok(self.auth.payload())
    }

    fn session_id(&self, hello: &[u8], payload: [u8; 16]) -> Result<[u8; 32], Error> {
        let mut state = self.state.lock().map_err(|_| invalid_state())?;
        let State::Started(shared) = &*state else {
            return Err(invalid_state());
        };
        let (id, key) = tls13::seal_reality_id(shared, hello, &payload).map_err(tls_error)?;
        *state = State::Bound(key.into());
        common::dialer::DialProgress::reality_write(5 + hello.len());
        Ok(id)
    }
}

// Only the authentication-bearing share needs the existing two-use X25519
// implementation. Rustls owns group selection, transcript, Finished and I/O.
struct Exchange(tls13::KeyShare);

impl ActiveKeyExchange for Exchange {
    fn group(&self) -> NamedGroup {
        self.0.group.into()
    }

    fn pub_key(&self) -> &[u8] {
        &self.0.public
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.0.agree(peer).map(Into::into).map_err(tls_error)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        (self.group() == NamedGroup::X25519MLKEM768)
            .then(|| (NamedGroup::X25519, &self.0.public[1184..]))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let secret = self.0.x25519_secret().ok_or_else(invalid_state)?;
        tls13::agree_x25519(secret, peer)
            .map(Into::into)
            .map_err(tls_error)
    }
}

// Errors raised by rustls before the verifier sees a leaf. Classify only
// typed failures, never transport error strings.
pub(super) fn handshake_error(error: std::io::Error) -> CoreError {
    use rustls::HandshakeType::{CertificateVerify, Finished};
    let class = match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::NoCertificatesPresented) => RealityFailure::EmptyCertificate,
        Some(Error::InappropriateHandshakeMessage {
            expect_types,
            got_type: Finished,
        }) if expect_types.as_slice() == [CertificateVerify] => {
            RealityFailure::MissingCertificateVerify
        }
        _ => return super::handshake_error(error),
    };
    tls13::record_reality_failure(class);
    msg(format!(
        "reality: verification failed [class={}]",
        class.label()
    ))
}
