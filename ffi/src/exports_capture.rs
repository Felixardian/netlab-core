// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// libbox `ReadUICaptureStatus`: processing state JSON. Service
/// may be NULL (not running) — then the inactive shape Go's
/// global status reports.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_read_capture_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    if service.is_null() {
        return guard(err_out, || {
            write_out(
                out,
                &json!({
                    "backend": "HTTP",
                    "active": false,
                    "rewriteActive": false,
                    "rewriteRules": 0,
                    "mitmActive": false,
                    "scriptsActive": false,
                    "scriptRules": 0,
                    "streamRules": 0,
                    "cronJobs": 0,
                    "eventJobs": 0,
                    "genericJobs": 0,
                    "connections": 0,
                    "skipped": 0,
                    "tlsOpened": 0,
                    "tlsFailed": 0,
                    "tlsNoRequest": 0,
                    "blockedQUIC": 0,
                    "plaintextConnections": 0,
                    "plaintextBytes": 0,
                    "parsedRequests": 0,
                })
                .to_string(),
            );
            SBFFI_OK
        });
    }
    // SAFETY: same contract as sbffi_processing_status.
    unsafe { sbffi_processing_status(service, out, err_out) }
}

/// Host signer callback for `GenerateUICaptureCA` (libbox
/// `UICaptureSigner.Sign`): sign the 32-byte SHA-256 digest,
/// write the ASN.1 DER ECDSA signature into sig_buf, set
/// *sig_len. Return 0 on success.
pub type SbCaptureSignFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    digest: *const u8,
    digest_len: usize,
    sig_buf: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
) -> i32;

pub(crate) struct CallbackSigner {
    pub(crate) public_key_der: Vec<u8>,
    pub(crate) sign: SbCaptureSignFn,
    pub(crate) user_data: usize,
}

// SAFETY: host contract — user_data + callback callable from any
// kernel thread while the CA is in use.
unsafe impl Send for CallbackSigner {}
unsafe impl Sync for CallbackSigner {}

impl engine::processing::MitmSigner for CallbackSigner {
    fn public_key_der(&self) -> Vec<u8> {
        self.public_key_der.clone()
    }
    fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>, CoreError> {
        if digest.len() != 32 {
            return Err(common::msg("unsupported MITM CA signature operation"));
        }
        let mut sig = vec![0u8; 80];
        let mut sig_len: usize = 0;
        // SAFETY: host callback contract.
        let code = unsafe {
            (self.sign)(
                self.user_data as *mut c_void,
                digest.as_ptr(),
                digest.len(),
                sig.as_mut_ptr(),
                sig.len(),
                &mut sig_len,
            )
        };
        if code != 0 || sig_len == 0 || sig_len > sig.len() {
            return Err(common::msg(
                "platform returned an invalid MITM CA signature",
            ));
        }
        sig.truncate(sig_len);
        Ok(sig)
    }
}

/// libbox `GenerateUICaptureCA`: build the SBR Root CA
/// certificate around a platform-held P-256 key; out is the
/// certificate PEM. The private key never crosses the boundary.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_generate_capture_ca(
    public_key_der: *const u8,
    public_key_len: usize,
    sign: Option<SbCaptureSignFn>,
    user_data: *mut c_void,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        if public_key_len > 1024 {
            return fail(err_out, SBFFI_ERROR, "MITM CA public key is too large");
        }
        if public_key_der.is_null() || sign.is_none() {
            return fail(
                err_out,
                SBFFI_INVALID,
                "public key and signer callback are required",
            );
        }
        // SAFETY: caller contract — public_key_len readable bytes.
        let der = unsafe { std::slice::from_raw_parts(public_key_der, public_key_len) }.to_vec();
        let signer = Arc::new(CallbackSigner {
            public_key_der: der,
            sign: sign.unwrap(),
            user_data: user_data as usize,
        });
        match engine::processing::generate_ca_with_signer(signer) {
            Ok(pem) => {
                write_out(out, &pem);
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Script notification callback (libbox
/// `UIScriptNotificationHandler.OnScriptNotification`).
pub type SbScriptNotificationFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    title: *const c_char,
    subtitle: *const c_char,
    body: *const c_char,
    url: *const c_char,
);

pub(crate) static SCRIPT_NOTIFICATION_HANDLER: Mutex<Option<(usize, SbScriptNotificationFn)>> =
    Mutex::new(None);

pub(crate) fn script_notifier_from_static() -> Option<engine::processing::ScriptNotifier> {
    let (user_data, callback) = (*SCRIPT_NOTIFICATION_HANDLER.lock().unwrap())?;
    Some(Arc::new(move |(title, subtitle, body, url)| {
        let fields: Vec<CString> = [title, subtitle, body, url]
            .into_iter()
            .map(|text| CString::new(text.replace('\0', " ")).unwrap_or_default())
            .collect();
        // SAFETY: host contract — user_data outlives registration.
        unsafe {
            callback(
                user_data as *mut c_void,
                fields[0].as_ptr(),
                fields[1].as_ptr(),
                fields[2].as_ptr(),
                fields[3].as_ptr(),
            )
        };
    }))
}

/// libbox `SetUIScriptNotificationHandler`: process-global like
/// Go. Pass NULL callback to clear. If `service` is non-NULL the
/// handler is also applied to its (possibly running) engine;
/// services created later pick it up at engine creation.
#[no_mangle]
pub unsafe extern "C" fn sbffi_ui_set_script_notification_handler(
    service: *mut SbService,
    callback: Option<SbScriptNotificationFn>,
    user_data: *mut c_void,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        *SCRIPT_NOTIFICATION_HANDLER.lock().unwrap() =
            callback.map(|callback| (user_data as usize, callback));
        if service.is_null() {
            return SBFFI_OK;
        }
        let service = match service_ref(service) {
            Ok(service) => service,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let inner = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(engine) = &inner.engine {
            engine
                .processing
                .set_script_notifier(script_notifier_from_static());
        }
        SBFFI_OK
    })
}
