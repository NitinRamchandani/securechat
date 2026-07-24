package com.securechat.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Cryptographic primitives for the chat channel.
 *
 * <p>Design notes, because the choices here are the point of the project:
 *
 * <ul>
 *   <li><b>AES-256-GCM</b> for the record layer. GCM is authenticated, so a
 *       tampered ciphertext fails to decrypt rather than decrypting to
 *       attacker-influenced plaintext. CBC without a separate MAC would not
 *       give that and is the usual mistake in a project of this shape.</li>
 *   <li><b>A fresh 12-byte IV per message</b>, prefixed to the ciphertext.
 *       12 bytes is GCM's native nonce size, so no additional derivation step
 *       runs inside the cipher. Reusing an IV under one key breaks GCM
 *       catastrophically, so the IV is drawn from {@link SecureRandom} every
 *       time and never derived from a counter the peer controls.</li>
 *   <li><b>RSA-2048 with OAEP</b> to wrap the session key. PKCS#1 v1.5 padding
 *       is not used; it is vulnerable to padding-oracle attacks.</li>
 *   <li><b>SHA-256 fingerprints</b> of public keys, so a user can verify the
 *       server out of band rather than trusting the key the socket hands
 *       them.</li>
 * </ul>
 *
 * <p>All methods are static and stateless. {@link SecureRandom} is shared and
 * is thread safe.
 */
public final class CryptoUtils {

    public static final String SYMMETRIC_ALGORITHM = "AES";
    public static final String SYMMETRIC_TRANSFORM = "AES/GCM/NoPadding";
    public static final String ASYMMETRIC_ALGORITHM = "RSA";
    public static final String ASYMMETRIC_TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    public static final String SIGNATURE_ALGORITHM = "SHA256withRSA";

    public static final int AES_KEY_BITS = 256;
    public static final int RSA_KEY_BITS = 2048;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final SecureRandom RANDOM = new SecureRandom();

    private CryptoUtils() {
    }

    // ---- Key generation --------------------------------------------------

    /** Generates a fresh RSA-2048 identity key pair. */
    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator gen = KeyPairGenerator.getInstance(ASYMMETRIC_ALGORITHM);
        gen.initialize(RSA_KEY_BITS, RANDOM);
        return gen.generateKeyPair();
    }

    /** Generates a fresh AES-256 session key. */
    public static SecretKey generateSessionKey() throws GeneralSecurityException {
        KeyGenerator gen = KeyGenerator.getInstance(SYMMETRIC_ALGORITHM);
        gen.init(AES_KEY_BITS, RANDOM);
        return gen.generateKey();
    }

    /** Fills a byte array with cryptographically strong random bytes. */
    public static byte[] randomBytes(int count) {
        byte[] out = new byte[count];
        RANDOM.nextBytes(out);
        return out;
    }

    // ---- Symmetric record layer -----------------------------------------

    /**
     * Encrypts a plaintext record.
     *
     * @param aad additional authenticated data, covered by the tag but not
     *            encrypted. The sequence number goes here so an attacker
     *            cannot reorder records without the tag failing.
     * @return {@code IV || ciphertext || tag}
     */
    public static byte[] encrypt(SecretKey key, byte[] plaintext, byte[] aad)
            throws GeneralSecurityException {
        byte[] iv = randomBytes(GCM_IV_BYTES);
        Cipher cipher = Cipher.getInstance(SYMMETRIC_TRANSFORM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        byte[] sealed = cipher.doFinal(plaintext);

        return ByteBuffer.allocate(iv.length + sealed.length)
                .put(iv)
                .put(sealed)
                .array();
    }

    /**
     * Decrypts a record produced by {@link #encrypt}.
     *
     * @throws GeneralSecurityException if the tag does not verify, which means
     *                                  the record was altered, truncated, or
     *                                  encrypted under a different key
     */
    public static byte[] decrypt(SecretKey key, byte[] record, byte[] aad)
            throws GeneralSecurityException {
        if (record.length < GCM_IV_BYTES + (GCM_TAG_BITS / 8)) {
            throw new GeneralSecurityException("record too short to contain IV and tag");
        }
        byte[] iv = Arrays.copyOfRange(record, 0, GCM_IV_BYTES);
        byte[] sealed = Arrays.copyOfRange(record, GCM_IV_BYTES, record.length);

        Cipher cipher = Cipher.getInstance(SYMMETRIC_TRANSFORM);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(sealed);
    }

    // ---- Key wrapping ----------------------------------------------------

    /** Wraps a session key under a peer's RSA public key. */
    public static byte[] wrapKey(PublicKey recipient, SecretKey sessionKey)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(ASYMMETRIC_TRANSFORM);
        cipher.init(Cipher.WRAP_MODE, recipient, RANDOM);
        return cipher.wrap(sessionKey);
    }

    /** Unwraps a session key with the local RSA private key. */
    public static SecretKey unwrapKey(PrivateKey self, byte[] wrapped)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(ASYMMETRIC_TRANSFORM);
        cipher.init(Cipher.UNWRAP_MODE, self);
        return (SecretKey) cipher.unwrap(wrapped, SYMMETRIC_ALGORITHM, Cipher.SECRET_KEY);
    }

    // ---- Signatures ------------------------------------------------------

    public static byte[] sign(PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
        sig.initSign(key, RANDOM);
        sig.update(data);
        return sig.sign();
    }

    public static boolean verify(PublicKey key, byte[] data, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initVerify(key);
            sig.update(data);
            return sig.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    // ---- Encoding and fingerprints --------------------------------------

    public static byte[] encodePublicKey(PublicKey key) {
        return key.getEncoded(); // X.509 SubjectPublicKeyInfo
    }

    public static PublicKey decodePublicKey(byte[] encoded) throws GeneralSecurityException {
        KeyFactory factory = KeyFactory.getInstance(ASYMMETRIC_ALGORITHM);
        return factory.generatePublic(new X509EncodedKeySpec(encoded));
    }

    /**
     * Human-comparable fingerprint of a public key, as colon-separated hex.
     *
     * <p>Displayed on both ends at handshake time. Comparing it over a
     * different channel is what turns trust-on-first-use into actual
     * authentication.
     */
    public static String fingerprint(PublicKey key) throws GeneralSecurityException {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] digest = sha.digest(key.getEncoded());
        StringBuilder sb = new StringBuilder(digest.length * 3);
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02X", digest[i]));
        }
        return sb.toString();
    }

    /** Short form of the fingerprint, first eight bytes, for log lines. */
    public static String shortFingerprint(PublicKey key) throws GeneralSecurityException {
        String full = fingerprint(key);
        return full.substring(0, Math.min(23, full.length()));
    }

    public static String toBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    public static byte[] fromBase64(String encoded) {
        return Base64.getDecoder().decode(encoded);
    }

    /**
     * Constant-time comparison. Used wherever a mismatch must not leak its
     * position through timing.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    /** Overwrites a buffer holding key material before it is dropped. */
    public static void wipe(byte[] sensitive) {
        if (sensitive != null) {
            Arrays.fill(sensitive, (byte) 0);
        }
    }

    /** Reconstructs an AES key from raw bytes, for tests and key import. */
    public static SecretKey secretKeyFromBytes(byte[] raw) {
        return new SecretKeySpec(raw, SYMMETRIC_ALGORITHM);
    }
}
