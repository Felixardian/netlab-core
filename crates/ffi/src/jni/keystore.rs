//! Native JNI storage for hosts without the optional ABI-4 callback pair.
//! Select once at registration. Never change providers after an error.
use super::{restore_thread_name, JNIEnv, JObject, JValue, JniCallbacks};
use ::jni::{errors::Result, objects::JByteArray};
use std::sync::Mutex;

const ALIAS: &str = "netlab.tailscale.identity.aes.v1";
const SIGNATURE: &str = "([B[B)[B";
const IV: usize = 12;
const TAG: usize = 16;
static KEY_ACCESS: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
pub(crate) enum Provider {
    Host,
    Android,
}

fn has_method(env: &mut JNIEnv, host: &JObject, name: &str) -> Option<bool> {
    let class = env.get_object_class(host).ok()?;
    if env.get_method_id(class, name, SIGNATURE).is_ok() {
        return Some(true);
    }
    let error = env.exception_occurred().ok()?;
    env.exception_clear().ok()?;
    if error.is_null()
        || !env
            .is_instance_of(error, "java/lang/NoSuchMethodError")
            .ok()?
    {
        return None;
    }
    Some(false)
}

pub(super) fn select(env: &mut JNIEnv, host: &JObject) -> Option<Provider> {
    let pair = (
        has_method(env, host, "tailscaleSeal"),
        has_method(env, host, "tailscaleOpen"),
    );
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
        return None;
    }
    match pair {
        (Some(true), Some(true)) => Some(Provider::Host),
        (Some(false), Some(false))
            if env
                .find_class("android/security/keystore/KeyGenParameterSpec$Builder")
                .is_ok() =>
        {
            Some(Provider::Android)
        }
        _ => {
            let _ = env.exception_clear();
            None
        }
    }
}

fn key<'a>(env: &mut JNIEnv<'a>, seal: bool) -> Result<JObject<'a>> {
    let _guard = KEY_ACCESS
        .lock()
        .map_err(|_| ::jni::errors::Error::NullPtr("storage unavailable"))?;
    let provider = env.new_string("AndroidKeyStore")?;
    let alias = env.new_string(ALIAS)?;
    let store = env
        .call_static_method(
            "java/security/KeyStore",
            "getInstance",
            "(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[JValue::Object(&provider)],
        )?
        .l()?;
    let null = JObject::null();
    env.call_method(
        &store,
        "load",
        "(Ljava/security/KeyStore$LoadStoreParameter;)V",
        &[JValue::Object(&null)],
    )?;
    let existing = env
        .call_method(
            &store,
            "getKey",
            "(Ljava/lang/String;[C)Ljava/security/Key;",
            &[JValue::Object(&alias), JValue::Object(&null)],
        )?
        .l()?;
    if !existing.is_null() {
        return Ok(existing);
    }
    // Never provision on open, overwrite an invalid alias, or export material.
    if !seal
        || env
            .call_method(
                &store,
                "containsAlias",
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&alias)],
            )?
            .z()?
    {
        return Err(::jni::errors::Error::NullPtr("key unavailable"));
    }
    let builder = env.new_object(
        "android/security/keystore/KeyGenParameterSpec$Builder",
        "(Ljava/lang/String;I)V",
        &[JValue::Object(&alias), JValue::Int(3)],
    )?; // PURPOSE_ENCRYPT | PURPOSE_DECRYPT
    for (field, value) in [
        ("setBlockModes", "GCM"),
        ("setEncryptionPaddings", "NoPadding"),
    ] {
        let item = env.new_string(value)?;
        let list = env.new_object_array(1, "java/lang/String", &item)?;
        env.call_method(
            &builder,
            field,
            "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
            &[JValue::Object(&list)],
        )?;
    }
    env.call_method(
        &builder,
        "setKeySize",
        "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Int(256)],
    )?;
    env.call_method(
        &builder,
        "setRandomizedEncryptionRequired",
        "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Bool(1)],
    )?;
    let spec = env
        .call_method(
            builder,
            "build",
            "()Landroid/security/keystore/KeyGenParameterSpec;",
            &[],
        )?
        .l()?;
    let algorithm = env.new_string("AES")?;
    let generator = env
        .call_static_method(
            "javax/crypto/KeyGenerator",
            "getInstance",
            "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
            &[JValue::Object(&algorithm), JValue::Object(&provider)],
        )?
        .l()?;
    env.call_method(
        &generator,
        "init",
        "(Ljava/security/spec/AlgorithmParameterSpec;)V",
        &[JValue::Object(&spec)],
    )?;
    env.call_method(generator, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?
        .l()
}

fn wipe(env: &mut JNIEnv, array: &JByteArray) -> Result<()> {
    let len = env.get_array_length(array)?;
    env.set_byte_array_region(array, 0, &vec![0; len as usize])
}

// Clear exceptions here. Throwable.toString can contain host data.
fn invoke(
    env: &mut JNIEnv,
    cb: &JniCallbacks,
    method: &str,
    aad: &[u8],
    input: &[u8],
) -> Result<Vec<u8>> {
    let seal = method == "tailscaleSeal";
    let provider = cb
        .storage
        .ok_or(::jni::errors::Error::NullPtr("storage unavailable"))?;
    let aad = env.byte_array_from_slice(aad)?;
    let mut prefix = Vec::new();
    let (receiver, method, input) = match provider {
        Provider::Host => (None, method, input),
        Provider::Android => {
            let (nonce, body) = if seal {
                (&[][..], input)
            } else if input.len() >= IV + TAG {
                input.split_at(IV)
            } else {
                return Err(::jni::errors::Error::NullPtr("short envelope"));
            };
            let handle = key(env, seal)?;
            let transformation = env.new_string("AES/GCM/NoPadding")?;
            let cipher = env
                .call_static_method(
                    "javax/crypto/Cipher",
                    "getInstance",
                    "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                    &[JValue::Object(&transformation)],
                )?
                .l()?;
            if seal {
                env.call_method(
                    &cipher,
                    "init",
                    "(ILjava/security/Key;)V",
                    &[JValue::Int(1), JValue::Object(&handle)],
                )?;
                let iv = env.call_method(&cipher, "getIV", "()[B", &[])?.l()?;
                prefix = env.convert_byte_array(JByteArray::from(iv))?;
                if prefix.len() != IV {
                    return Err(::jni::errors::Error::NullPtr("invalid IV"));
                }
            } else {
                let iv = env.byte_array_from_slice(nonce)?;
                let spec = env.new_object(
                    "javax/crypto/spec/GCMParameterSpec",
                    "(I[B)V",
                    &[JValue::Int(128), JValue::Object(&iv)],
                )?;
                env.call_method(
                    &cipher,
                    "init",
                    "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
                    &[
                        JValue::Int(2),
                        JValue::Object(&handle),
                        JValue::Object(&spec),
                    ],
                )?;
            }
            env.call_method(&cipher, "updateAAD", "([B)V", &[JValue::Object(&aad)])?;
            (Some(cipher), "doFinal", body)
        }
    };
    let bytes = env.byte_array_from_slice(input)?;
    let call = if let Some(cipher) = receiver {
        env.call_method(cipher, method, "([B)[B", &[JValue::Object(&bytes)])
    } else {
        env.call_method(
            cb.object.as_obj(),
            method,
            SIGNATURE,
            &[JValue::Object(&aad), JValue::Object(&bytes)],
        )
    };
    if call.is_err() {
        let _ = env.exception_clear();
    }
    wipe(env, &bytes)?;
    let result = JByteArray::from(call?.l()?);
    if result.is_null() {
        return Err(::jni::errors::Error::NullPtr("storage failure"));
    }
    let data = env.convert_byte_array(&result);
    wipe(env, &result)?;
    let data = data?;
    if prefix.is_empty() {
        return Ok(data);
    }
    if data.len() != input.len() + TAG {
        return Err(::jni::errors::Error::NullPtr("invalid tag length"));
    }
    prefix.extend_from_slice(&data);
    Ok(prefix)
}

pub(super) fn exchange(
    cb: &JniCallbacks,
    method: &str,
    aad: &[u8],
    input: &[u8],
) -> Option<Vec<u8>> {
    let mut env = cb.vm.attach_current_thread_as_daemon().ok()?;
    restore_thread_name();
    let result = env.with_local_frame(64, |env| invoke(env, cb, method, aad, input));
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
        return None;
    }
    result.ok()
}
