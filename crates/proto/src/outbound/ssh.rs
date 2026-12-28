//! SSH outbound, reproduced from official sources:
//! - `option/ssh.go` SSHOutboundOptions (user/password/private_key/
//!   private_key_path/private_key_passphrase/host_key/
//!   host_key_algorithms/client_version/cipher/mac/kex_algorithm).
//! - `protocol/ssh/outbound.go` NewOutbound/connect/DialContext:
//!   server_port 0 -> 22, user "" -> "root", client_version "" ->
//!   random `SSH-2.0-OpenSSH_7.x`/`8.x`, auth methods in order
//!   password then private key, host_key empty = accept any,
//!   non-empty = exact key match else "host key mismatch", one
//!   shared client session multiplexing direct-tcpip channels,
//!   TCP only (ListenPacket invalid).
//!
//! Implementation: russh (generic crates.io SSH library; ring
//! backend to match the rustls provider used elsewhere, rsa +
//! flate2 for key/compression compatibility). Deviations
//! (explicit): private/host key parse errors surface on first
//! dial, not at outbound construction; idle-session closing
//! (closeIdle/streams counting) is not modeled, the session is
//! kept for reuse; cipher/mac/kex names outside russh's known set
//! error explicitly instead of failing negotiation; no auth
//! method configured tries "none" auth like x/crypto/ssh.

use common::{msg, BoxStream, CoreError, Target};
use russh::keys::{decode_secret_key, Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use std::borrow::Cow;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct SshParams {
    pub user: String,
    pub password: String,
    pub private_key: Vec<String>,
    pub private_key_path: String,
    pub private_key_passphrase: String,
    pub host_key: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub client_version: String,
    pub cipher: Vec<String>,
    pub mac: Vec<String>,
    pub kex_algorithm: Vec<String>,
}

struct Handler {
    host_keys: Vec<PublicKey>,
}

impl russh::client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // protocol/ssh/outbound.go HostKeyCallback.
        if self.host_keys.is_empty() {
            return Ok(true);
        }
        match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => Ok(self
                .host_keys
                .iter()
                .any(|host_key| host_key.key_data() == key.key_data())),
            // A certificate never equals a configured plain key
            // upstream (marshal comparison), so it mismatches.
            russh::keys::PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }
}

pub struct SshClient {
    params: SshParams,
    handle: Mutex<Option<Arc<russh::client::Handle<Handler>>>>,
}

fn expand_env(path: &str) -> String {
    // os.ExpandEnv subset: $VAR and ${VAR}.
    let mut out = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let name: String = if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                name.push(c);
            }
            name
        } else {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            name
        };
        if name.is_empty() {
            out.push('$');
        } else {
            out.push_str(&std::env::var(&name).unwrap_or_default());
        }
    }
    out
}

fn random_version() -> String {
    // protocol/ssh/outbound.go randomVersion.
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).expect("getrandom");
    if b[0] % 2 == 0 {
        format!("SSH-2.0-OpenSSH_7.{}", b[1] % 10)
    } else {
        format!("SSH-2.0-OpenSSH_8.{}", b[1] % 9)
    }
}

fn map_names<T: Copy>(
    names: &[String],
    table: &[(&str, T)],
    what: &str,
) -> Result<Vec<T>, CoreError> {
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for name in names {
        match table.iter().find(|(n, _)| n == name) {
            Some((_, value)) => out.push(*value),
            None => unknown.push(name.as_str()),
        }
    }
    if unknown.is_empty() {
        Ok(out)
    } else {
        Err(msg(format!(
            "ssh outbound: unimplemented {what}: {}",
            unknown.join(", ")
        )))
    }
}

impl SshClient {
    pub fn new(params: SshParams) -> Self {
        Self {
            params,
            handle: Mutex::new(None),
        }
    }

    /// InterfaceUpdated (network switch): drop the
    /// shared session handle — it rides a connection
    /// pinned to the old network, and the next dial must
    /// reconnect/re-authenticate on the new one. Sync
    /// and best-effort on the handle lock (held across
    /// an in-flight connect+auth); the engine also
    /// orphans this client on reset (map drain), so a
    /// contended lock cannot make a later dial reuse it.
    /// Dropping the last handle ends the russh session
    /// task once in-flight channels close (close-all
    /// kills those streams on reset).
    pub fn reset_network(&self) {
        if let Ok(mut slot) = self.handle.try_lock() {
            *slot = None;
        }
    }

    fn parse_private_key(&self) -> Result<Option<PrivateKey>, CoreError> {
        if self.params.private_key.is_empty() && self.params.private_key_path.is_empty() {
            return Ok(None);
        }
        let text = if !self.params.private_key.is_empty() {
            self.params.private_key.join("\n")
        } else {
            std::fs::read_to_string(expand_env(&self.params.private_key_path))
                .map_err(|e| msg(format!("read private key: {e}")))?
        };
        let passphrase = if self.params.private_key_passphrase.is_empty() {
            None
        } else {
            Some(self.params.private_key_passphrase.as_str())
        };
        decode_secret_key(&text, passphrase)
            .map(Some)
            .map_err(|e| msg(format!("parse private key: {e}")))
    }

    fn parse_host_keys(&self) -> Result<Vec<PublicKey>, CoreError> {
        let mut out = Vec::new();
        for host_key in &self.params.host_key {
            let key = PublicKey::from_openssh(host_key)
                .map_err(|e| msg(format!("parse host key: {host_key}: {e}")))?;
            out.push(key);
        }
        Ok(out)
    }

    fn config(&self) -> Result<russh::client::Config, CoreError> {
        let mut config = russh::client::Config {
            client_id: russh::SshId::Standard(Cow::Owned(
                if self.params.client_version.is_empty() {
                    random_version()
                } else {
                    self.params.client_version.clone()
                },
            )),
            ..Default::default()
        };
        if !self.params.host_key_algorithms.is_empty() {
            let mut algorithms = Vec::new();
            let mut unknown = Vec::new();
            for name in &self.params.host_key_algorithms {
                match name.parse::<Algorithm>() {
                    Ok(algorithm) => algorithms.push(algorithm),
                    Err(_) => unknown.push(name.as_str()),
                }
            }
            if !unknown.is_empty() {
                return Err(msg(format!(
                    "ssh outbound: unimplemented host_key_algorithms: {}",
                    unknown.join(", ")
                )));
            }
            config.preferred.key = Cow::Owned(algorithms);
        }
        if !self.params.cipher.is_empty() {
            use russh::cipher::*;
            config.preferred.cipher = Cow::Owned(map_names(
                &self.params.cipher,
                &[
                    ("aes128-ctr", AES_128_CTR),
                    ("aes192-ctr", AES_192_CTR),
                    ("aes256-ctr", AES_256_CTR),
                    ("aes128-cbc", AES_128_CBC),
                    ("aes192-cbc", AES_192_CBC),
                    ("aes256-cbc", AES_256_CBC),
                    ("aes128-gcm@openssh.com", AES_128_GCM),
                    ("aes256-gcm@openssh.com", AES_256_GCM),
                    ("chacha20-poly1305@openssh.com", CHACHA20_POLY1305),
                ],
                "cipher",
            )?);
        }
        if !self.params.mac.is_empty() {
            use russh::mac::*;
            config.preferred.mac = Cow::Owned(map_names(
                &self.params.mac,
                &[
                    ("hmac-sha1", HMAC_SHA1),
                    ("hmac-sha2-256", HMAC_SHA256),
                    ("hmac-sha2-512", HMAC_SHA512),
                    ("hmac-sha1-etm@openssh.com", HMAC_SHA1_ETM),
                    ("hmac-sha2-256-etm@openssh.com", HMAC_SHA256_ETM),
                    ("hmac-sha2-512-etm@openssh.com", HMAC_SHA512_ETM),
                ],
                "mac",
            )?);
        }
        if !self.params.kex_algorithm.is_empty() {
            use russh::kex::*;
            config.preferred.kex = Cow::Owned(map_names(
                &self.params.kex_algorithm,
                &[
                    ("curve25519-sha256", CURVE25519),
                    ("curve25519-sha256@libssh.org", CURVE25519_PRE_RFC_8731),
                    ("mlkem768x25519-sha256", MLKEM768X25519_SHA256),
                    ("diffie-hellman-group-exchange-sha256", DH_GEX_SHA256),
                    ("diffie-hellman-group14-sha256", DH_G14_SHA256),
                    ("diffie-hellman-group15-sha512", DH_G15_SHA512),
                    ("diffie-hellman-group16-sha512", DH_G16_SHA512),
                    ("diffie-hellman-group17-sha512", DH_G17_SHA512),
                    ("diffie-hellman-group18-sha512", DH_G18_SHA512),
                    ("ecdh-sha2-nistp256", ECDH_SHA2_NISTP256),
                    ("ecdh-sha2-nistp384", ECDH_SHA2_NISTP384),
                    ("ecdh-sha2-nistp521", ECDH_SHA2_NISTP521),
                ],
                "kex_algorithm",
            )?);
        }
        Ok(config)
    }

    /// Dial `target` over a direct-tcpip channel, connecting and
    /// authenticating the shared session on first use. `connect`
    /// supplies the transport to the SSH server (detour-aware).
    pub async fn dial<F, Fut>(&self, target: &Target, connect: F) -> Result<BoxStream, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        let handle = {
            let mut slot = self.handle.lock().await;
            match &*slot {
                Some(handle) if !handle.is_closed() => handle.clone(),
                _ => {
                    let handle = Arc::new(self.connect(connect).await?);
                    *slot = Some(handle.clone());
                    handle
                }
            }
        };
        let channel = handle
            .channel_open_direct_tcpip(target.host.clone(), target.port as u32, "127.0.0.1", 0)
            .await
            .map_err(|e| msg(format!("ssh: open direct-tcpip channel: {e}")))?;
        Ok(Box::pin(channel.into_stream()))
    }

    async fn connect<F, Fut>(&self, connect: F) -> Result<russh::client::Handle<Handler>, CoreError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<BoxStream, CoreError>>,
    {
        let private_key = self.parse_private_key()?;
        let host_keys = self.parse_host_keys()?;
        let config = Arc::new(self.config()?);
        let stream = connect().await?;
        let mut handle = russh::client::connect_stream(config, stream, Handler { host_keys })
            .await
            .map_err(|e| msg(format!("connect to ssh server: {e}")))?;
        let user = if self.params.user.is_empty() {
            "root"
        } else {
            self.params.user.as_str()
        };
        // Auth methods in official order: password, then public key.
        let mut authenticated = false;
        if !self.params.password.is_empty() {
            authenticated = handle
                .authenticate_password(user, self.params.password.clone())
                .await
                .map_err(|e| msg(format!("connect to ssh server: {e}")))?
                .success();
        }
        if !authenticated {
            if let Some(key) = private_key {
                let hash_alg = if key.algorithm().is_rsa() {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|e| msg(format!("connect to ssh server: {e}")))?
                        .flatten()
                } else {
                    None
                };
                authenticated = handle
                    .authenticate_publickey(
                        user,
                        PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                    )
                    .await
                    .map_err(|e| msg(format!("connect to ssh server: {e}")))?
                    .success();
            }
        }
        if !authenticated
            && self.params.password.is_empty()
            && self.params.private_key.is_empty()
            && self.params.private_key_path.is_empty()
        {
            authenticated = handle
                .authenticate_none(user)
                .await
                .map_err(|e| msg(format!("connect to ssh server: {e}")))?
                .success();
        }
        if !authenticated {
            return Err(msg("connect to ssh server: unable to authenticate"));
        }
        Ok(handle)
    }
}
