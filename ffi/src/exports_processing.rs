// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

/// SBR `GenerateUICaptureCA` equivalent for hosts without a
/// keystore signer: generates a P-256 CA and returns JSON
/// `{cert_pem, cert_der_b64, key_pem}`. The host must store
/// key_pem privately (SBR keeps the key in Android Keystore and
/// only exports the certificate; see sbffi_service_set_mitm_ca).
#[no_mangle]
pub unsafe extern "C" fn sbffi_mitm_generate_ca(
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || match engine::processing::generate_ca() {
        Ok(ca) => {
            let value = json!({
                "cert_pem": ca.cert_pem,
                "cert_der_b64": engine::processing::base64_encode(&ca.cert_der),
                "key_pem": ca.key_pem,
            });
            write_out(out, &value.to_string());
            SBFFI_OK
        }
        Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
    })
}

/// SBR `NeedsUIMITMCA`: does this config (after module
/// expansion) enable MitM with at least one host?
#[no_mangle]
pub unsafe extern "C" fn sbffi_needs_mitm_ca(
    config: *const c_char,
    out_needs: *mut i32,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::needs_mitm_ca(&config) {
            Ok(needs) => {
                if !out_needs.is_null() {
                    // SAFETY: caller-provided out pointer.
                    unsafe { *out_needs = i32::from(needs) };
                }
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Supply the MitM CA (libbox OverrideOptions MitmCertificate +
/// signer; here cert + PKCS#8 key PEM for hosts without a
/// keystore signer). Call before start; also applies to a
/// running engine.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_mitm_ca(
    service: *mut SbService,
    cert_pem: *const c_char,
    key_pem: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let cert_pem = match cstr_to_string(cert_pem) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    let key_pem = match cstr_to_string(key_pem) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            if let Some(engine) = &inner.engine {
                engine
                    .set_mitm_ca(&cert_pem, &key_pem)
                    .map_err(|e| e.to_string())?;
            }
            inner.mitm_cert_pem = Some(cert_pem);
            inner.mitm_key_pem = Some(key_pem);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Script persistent-store directory (libbox OverrideOptions
/// ProcessingDirectory). Call before start.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_processing_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let directory = match cstr_to_string(directory) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            if let Some(engine) = &inner.engine {
                engine
                    .processing
                    .set_store_directory(&directory)
                    .map_err(|e| e.to_string())?;
            }
            inner.processing_directory = Some(directory);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// libbox SetupOptions.WorkingPath. Call before start.
#[no_mangle]
pub unsafe extern "C" fn sbffi_service_set_working_directory(
    service: *mut SbService,
    directory: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let directory = match cstr_to_string(directory) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            inner.working_directory = Some(directory);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// SBR `ReadUICaptureStatus`: processing state JSON
/// (mitmActive/rewriteActive/scriptsActive/rule counts).
#[no_mangle]
pub unsafe extern "C" fn sbffi_processing_status(
    service: *mut SbService,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            Ok(Some(engine.processing_status().to_string()))
        },
        out,
    )
}

/// Stored module list with enable state (experimental.modules).
#[no_mangle]
pub unsafe extern "C" fn sbffi_modules(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::parse(&config) {
            Ok(options) => {
                let modules: Vec<Value> = options
                    .experimental
                    .modules
                    .iter()
                    .map(|module| {
                        let parsed = option::read_module(module);
                        json!({
                            "id": module.id,
                            "name": if parsed.name.is_empty() {
                                module.name.clone().unwrap_or_default()
                            } else {
                                parsed.name.clone()
                            },
                            "url": module.url,
                            "enabled": module.enabled,
                            "supported": parsed.supported,
                            "error": parsed.error,
                            "hasScripts": parsed.has_scripts,
                            "updatedAt": module.updated_at,
                        })
                    })
                    .collect();
                write_out(out, &Value::Array(modules).to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// SBR `DescribeProfileModule`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_describe_module(
    config: *const c_char,
    id: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        let id = match cstr_to_string(id) {
            Ok(value) => value,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::describe_module(&config, &id) {
            Ok(value) => {
                write_out(out, &value.to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// SBR `DescribeProfileModulePanels`.
#[no_mangle]
pub unsafe extern "C" fn sbffi_module_panels(
    config: *const c_char,
    out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    guard(err_out, || {
        let config = match cstr_to_string(config) {
            Ok(config) => config,
            Err(message) => return fail(err_out, SBFFI_INVALID, message),
        };
        match option::expand_modules_with_panels(&config) {
            Ok((_, panels)) => {
                write_out(out, &Value::Array(panels).to_string());
                SBFFI_OK
            }
            Err(error) => fail(err_out, SBFFI_ERROR, error.to_string()),
        }
    })
}

/// Run one generic/event/cron script task by index (panel taps).
#[no_mangle]
pub unsafe extern "C" fn sbffi_run_script_task(
    service: *mut SbService,
    kind: *const c_char,
    index: i32,
    err_out: *mut *mut c_char,
) -> i32 {
    let kind = match cstr_to_string(kind) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            let index = usize::try_from(index)
                .map_err(|_| "script task index must be non-negative".to_string())?;
            engine
                .run_script_task(&kind, index)
                .map_err(|e| e.to_string())?;
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}

/// Fire a script lifecycle event (network-changed /
/// engine-started / profile-reloaded).
#[no_mangle]
pub unsafe extern "C" fn sbffi_notify_script_event(
    service: *mut SbService,
    event: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    let event = match cstr_to_string(event) {
        Ok(value) => value,
        Err(message) => return fail(err_out, SBFFI_INVALID, message),
    };
    with_service(
        service,
        err_out,
        |inner| {
            let engine = inner.ensure_engine()?;
            engine.notify_script_event(&event);
            Ok(None)
        },
        std::ptr::null_mut(),
    )
}
