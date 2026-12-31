package net.netlab.probe.contract;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Compile-only reference for a host implementation of StorageCrypto. Per-profile
 * alias, serialized lifecycle on a worker. No JNI entry or production wiring here.
 */
public final class AndroidStorageCrypto {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final int IV = 12;
    private static final int TAG = 16;
    private static final int LIMIT = 4096;
    private final SecretKey handle;

    private AndroidStorageCrypto(SecretKey handle) {
        this.handle = Objects.requireNonNull(handle);
    }

    private static KeyStore store() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(PROVIDER);
        store.load(null);
        return store;
    }

    // Only after explicit first enrollment. The host must serialize across processes
    // and check that this profile has neither previous state nor a pending commit.
    public static AndroidStorageCrypto provisionNew(String alias)
            throws GeneralSecurityException, IOException {
        if (alias.isEmpty() || store().containsAlias(alias)) {
            throw new GeneralSecurityException("profile unavailable");
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
        generator.init(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setKeySize(256)
                .build());
        return new AndroidStorageCrypto(generator.generateKey());
    }

    // Never regenerate on restart or after invalidation.
    public static AndroidStorageCrypto loadExisting(String alias)
            throws GeneralSecurityException, IOException {
        java.security.Key entry = store().getKey(alias, null);
        if (!(entry instanceof SecretKey)) {
            throw new GeneralSecurityException("profile unavailable");
        }
        return new AndroidStorageCrypto((SecretKey) entry);
    }

    // Caller supplies a disposable cleartext copy. The platform generates the IV.
    public byte[] seal(byte[] aad, byte[] clear) throws GeneralSecurityException {
        try {
            if (clear.length == 0 || clear.length > LIMIT - IV - TAG) {
                throw new GeneralSecurityException("invalid size");
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, handle);
            byte[] iv = cipher.getIV();
            if (iv.length != IV) throw new GeneralSecurityException("invalid IV size");
            cipher.updateAAD(aad);
            byte[] sealed = new byte[IV + clear.length + TAG];
            System.arraycopy(iv, 0, sealed, 0, IV);
            if (cipher.doFinal(clear, 0, clear.length, sealed, IV) != clear.length + TAG) {
                throw new GeneralSecurityException("invalid output size");
            }
            return sealed;
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    // The bridge must wipe the returned array immediately after copying, even on error.
    public byte[] open(byte[] aad, byte[] sealed) throws GeneralSecurityException {
        if (sealed.length <= IV + TAG || sealed.length > LIMIT) {
            throw new GeneralSecurityException("invalid size");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, handle, new GCMParameterSpec(TAG * 8, sealed, 0, IV));
        cipher.updateAAD(aad);
        return cipher.doFinal(sealed, IV, sealed.length - IV);
    }
}
