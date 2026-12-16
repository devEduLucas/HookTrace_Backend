package com.hooktrace.webhook;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Encrypts the original webhook query string with AES-256-GCM before it is
 * persisted. A purpose-specific subkey prevents key reuse with header data.
 */
@Service
public class QueryStringEncryptionService {

    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final byte[] ASSOCIATED_DATA =
            "hooktrace:webhook-event-query-string:v1".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecretKeySpec encryptionKey;

    public QueryStringEncryptionService(
            @Value("${app.ingest.query-encryption-key}") String configuredSecret
    ) {
        if (configuredSecret == null || configuredSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("INGESTION_QUERY_ENCRYPTION_KEY deve possuir pelo menos 32 bytes.");
        }
        this.encryptionKey = new SecretKeySpec(deriveKey(configuredSecret), "AES");
    }

    public byte[] encrypt(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return null;
        }
        try {
            byte[] nonce = new byte[NONCE_LENGTH];
            SECURE_RANDOM.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(ASSOCIATED_DATA);
            byte[] encrypted = cipher.doFinal(rawQuery.getBytes(StandardCharsets.UTF_8));

            return ByteBuffer.allocate(nonce.length + encrypted.length)
                    .put(nonce)
                    .put(encrypted)
                    .array();
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível proteger a query string do webhook.", exception);
        }
    }

    public String decrypt(byte[] encryptedQuery) {
        if (encryptedQuery == null || encryptedQuery.length == 0) {
            return "";
        }
        if (encryptedQuery.length <= NONCE_LENGTH) {
            throw new IllegalStateException("Conteúdo criptografado da query string inválido.");
        }
        try {
            ByteBuffer buffer = ByteBuffer.wrap(encryptedQuery);
            byte[] nonce = new byte[NONCE_LENGTH];
            buffer.get(nonce);
            byte[] encrypted = new byte[buffer.remaining()];
            buffer.get(encrypted);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(ASSOCIATED_DATA);
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível descriptografar a query string do webhook.", exception);
        }
    }

    private static byte[] deriveKey(String secret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal("hooktrace:webhook-query-encryption:v1".getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível derivar a chave de criptografia da query string.", exception);
        }
    }
}
