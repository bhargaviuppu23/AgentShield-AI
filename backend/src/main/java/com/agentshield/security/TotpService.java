package com.agentshield.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;

/**
 * Pure-Java RFC 6238 TOTP MFA service with AES-256-GCM encrypted secret storage.
 * Uses a dedicated MFA_ENCRYPTION_KEY when configured, or an independent HKDF-SHA256
 * derived key (RFC 5869) with domain separation so the AES key is never identical to
 * the JWT signing key.
 */
@Service
public class TotpService {

    private static final Logger log = LoggerFactory.getLogger(TotpService.class);
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final long TIME_STEP_SECONDS = 30L;
    private static final int DIGITS = 6;
    private static final byte[] HKDF_SALT = "AgentShield-AI::MFA-TOTP-KeySalt::v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] HKDF_INFO = "agentshield-ai:mfa-totp-aes256-gcm:v1".getBytes(StandardCharsets.UTF_8);

    private final SecretKey encryptionKey;
    private final SecureRandom secureRandom = new SecureRandom();

    @Autowired
    public TotpService(
            @Value("${app.mfa.encryption-key:${MFA_ENCRYPTION_KEY:}}") String dedicatedKey,
            @Value("${app.jwt.secret:}") String jwtSecretFallback
    ) {
        if (dedicatedKey != null && !dedicatedKey.isBlank()) {
            byte[] keyMaterial = decodeKeyMaterial(dedicatedKey.trim());
            if (keyMaterial.length < 32) {
                throw new IllegalArgumentException("MFA_ENCRYPTION_KEY must provide at least 32 bytes of key material.");
            }
            this.encryptionKey = new SecretKeySpec(hkdfSha256(keyMaterial, HKDF_SALT, HKDF_INFO, 32), "AES");
        } else if (jwtSecretFallback != null && jwtSecretFallback.trim().length() >= 32) {
            // Cryptographically independent HKDF-SHA256 derived subkey (RFC 5869) with domain separation
            byte[] ikm = jwtSecretFallback.trim().getBytes(StandardCharsets.UTF_8);
            this.encryptionKey = new SecretKeySpec(hkdfSha256(ikm, HKDF_SALT, HKDF_INFO, 32), "AES");
            log.warn("MFA_ENCRYPTION_KEY is not set. Using an HKDF-SHA256 domain-separated key derived from server secret material. Set a dedicated MFA_ENCRYPTION_KEY in production.");
        } else {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            this.encryptionKey = new SecretKeySpec(random, "AES");
            log.warn("Neither MFA_ENCRYPTION_KEY nor JWT_SECRET is set. Using ephemeral AES-256 key for this process lifetime.");
        }
    }

    public String generateBase32Secret() {
        byte[] raw = new byte[20]; // 160-bit secret per RFC 4226 / RFC 6238
        secureRandom.nextBytes(raw);
        return base32Encode(raw);
    }

    public String buildOtpAuthUri(String issuer, String accountEmail, String base32Secret) {
        String safeIssuer = urlEncode(issuer);
        String safeAccount = urlEncode(accountEmail);
        return "otpauth://totp/" + safeIssuer + ":" + safeAccount
                + "?secret=" + base32Secret
                + "&issuer=" + safeIssuer
                + "&algorithm=SHA1&digits=6&period=30";
    }

    public String encryptSecret(String base32Secret) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = cipher.doFinal(base32Secret.getBytes(StandardCharsets.UTF_8));
            ByteBuffer bb = ByteBuffer.allocate(iv.length + ct.length);
            bb.put(iv);
            bb.put(ct);
            return Base64.getEncoder().encodeToString(bb.array());
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to encrypt MFA secret.");
        }
    }

    public String decryptSecret(String encryptedBase64) {
        try {
            byte[] combined = Base64.getDecoder().decode(encryptedBase64);
            byte[] iv = new byte[GCM_IV_BYTES];
            byte[] ct = new byte[combined.length - GCM_IV_BYTES];
            System.arraycopy(combined, 0, iv, 0, GCM_IV_BYTES);
            System.arraycopy(combined, GCM_IV_BYTES, ct, 0, ct.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to decrypt MFA secret.");
        }
    }

    /**
     * Verifies a 6-digit TOTP code against the encrypted secret and returns the matched
     * time-step counter (> lastUsedStep) on success, or -1L on failure/replay.
     */
    public long verifyAndReturnStep(String encryptedSecret, String code, long lastUsedStep, Instant now) {
        if (encryptedSecret == null || encryptedSecret.isBlank() || code == null) return -1L;
        String clean = code.trim().replaceAll("\\s+", "");
        if (!clean.matches("\\d{6}")) return -1L;

        String secret = decryptSecret(encryptedSecret);
        byte[] key = base32Decode(secret);
        long currentStep = Math.floorDiv(now.getEpochSecond(), TIME_STEP_SECONDS);

        for (long delta = -1; delta <= 1; delta++) {
            long step = currentStep + delta;
            if (step <= lastUsedStep) {
                continue; // Replay prevention: step already consumed
            }
            String expected = generateCode(key, step);
            if (constantTimeEquals(expected, clean)) {
                return step;
            }
        }
        return -1L;
    }

    public String generateCurrentCode(String base32Secret, Instant now) {
        long step = Math.floorDiv(now.getEpochSecond(), TIME_STEP_SECONDS);
        return generateCode(base32Decode(base32Secret), step);
    }

    private String generateCode(byte[] key, long counter) {
        try {
            byte[] counterBytes = ByteBuffer.allocate(8).putLong(counter).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(counterBytes);
            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % (int) Math.pow(10, DIGITS);
            return String.format("%0" + DIGITS + "d", otp);
        } catch (Exception ex) {
            throw new IllegalStateException("Unable to compute TOTP code.");
        }
    }

    private boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) {
        try {
            // HKDF-Extract
            Mac extract = Mac.getInstance("HmacSHA256");
            extract.init(new SecretKeySpec(salt, "HmacSHA256"));
            byte[] prk = extract.doFinal(ikm);

            // HKDF-Expand (single 32-byte block for AES-256)
            Mac expand = Mac.getInstance("HmacSHA256");
            expand.init(new SecretKeySpec(prk, "HmacSHA256"));
            expand.update(info);
            expand.update((byte) 1);
            byte[] okm = expand.doFinal();
            byte[] out = new byte[length];
            System.arraycopy(okm, 0, out, 0, length);
            return out;
        } catch (Exception ex) {
            throw new IllegalStateException("HKDF-SHA256 unavailable.");
        }
    }

    private byte[] decodeKeyMaterial(String raw) {
        try {
            byte[] decoded = Base64.getDecoder().decode(raw);
            if (decoded.length >= 32) return decoded;
        } catch (IllegalArgumentException ignored) {
        }
        return raw.getBytes(StandardCharsets.UTF_8);
    }

    private String base32Encode(byte[] data) {
        StringBuilder out = new StringBuilder();
        int buffer = 0, bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                out.append(BASE32_ALPHABET.charAt((buffer >> (bitsLeft - 5)) & 31));
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) {
            out.append(BASE32_ALPHABET.charAt((buffer << (5 - bitsLeft)) & 31));
        }
        return out.toString();
    }

    private byte[] base32Decode(String base32) {
        String clean = base32.trim().toUpperCase().replace("=", "").replaceAll("\\s+", "");
        byte[] out = new byte[(clean.length() * 5) / 8];
        int buffer = 0, bitsLeft = 0, idx = 0;
        for (char c : clean.toCharArray()) {
            int val = BASE32_ALPHABET.indexOf(c);
            if (val < 0) continue;
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[idx++] = (byte) ((buffer >> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        return out;
    }

    private String urlEncode(String value) {
        return java.net.URLEncoder.encode(value != null ? value : "", StandardCharsets.UTF_8);
    }
}
