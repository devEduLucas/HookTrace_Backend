package com.hooktrace.webhook;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Encrypts sensitive incoming webhook headers at rest with AES-256-GCM.
 * A purpose-specific key is derived from the configured secret so it is not
 * reused directly for JWT signing or other application features.
 */
@Service
public class SensitiveHeaderEncryptionService {

    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final byte[] ASSOCIATED_DATA =
            "hooktrace:webhook-event-sensitive-headers:v1".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final SecretKeySpec encryptionKey;

    public SensitiveHeaderEncryptionService(
            @Value("${app.ingest.encryption-key}") String configuredSecret
    ) {
        if (configuredSecret == null || configuredSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("INGESTION_ENCRYPTION_KEY deve possuir pelo menos 32 bytes.");
        }
        this.encryptionKey = new SecretKeySpec(deriveKey(configuredSecret), "AES");
    }

    public byte[] encrypt(Map<String, List<String>> headers) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }

        try {
            byte[] nonce = new byte[NONCE_LENGTH];
            SECURE_RANDOM.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(ASSOCIATED_DATA);
            byte[] encrypted = cipher.doFinal(serialize(headers));

            return ByteBuffer.allocate(nonce.length + encrypted.length)
                    .put(nonce)
                    .put(encrypted)
                    .array();
        } catch (GeneralSecurityException | IOException exception) {
            throw new IllegalStateException("Não foi possível proteger os headers sensíveis do webhook.", exception);
        }
    }

    /**
     * Decryption is intentionally internal to the backend and will be used by
     * trusted processing such as Replay. The public event API never returns this data.
     */
    public Map<String, List<String>> decrypt(byte[] encryptedHeaders) {
        if (encryptedHeaders == null || encryptedHeaders.length == 0) {
            return Map.of();
        }
        if (encryptedHeaders.length <= NONCE_LENGTH) {
            throw new IllegalStateException("Conteúdo criptografado de headers inválido.");
        }

        try {
            ByteBuffer buffer = ByteBuffer.wrap(encryptedHeaders);
            byte[] nonce = new byte[NONCE_LENGTH];
            buffer.get(nonce);
            byte[] encrypted = new byte[buffer.remaining()];
            buffer.get(encrypted);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(ASSOCIATED_DATA);
            return deserialize(cipher.doFinal(encrypted));
        } catch (GeneralSecurityException | IOException exception) {
            throw new IllegalStateException("Não foi possível descriptografar os headers sensíveis do webhook.", exception);
        }
    }

    private static byte[] deriveKey(String secret) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal("hooktrace:webhook-header-encryption:v1".getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Não foi possível derivar a chave de criptografia.", exception);
        }
    }

    private static byte[] serialize(Map<String, List<String>> headers) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(headers.size());
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                writeString(output, entry.getKey());
                List<String> values = entry.getValue();
                output.writeInt(values.size());
                for (String value : values) {
                    writeString(output, value);
                }
            }
        }
        return bytes.toByteArray();
    }

    private static Map<String, List<String>> deserialize(byte[] payload) throws IOException {
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(payload))) {
            int headerCount = input.readInt();
            if (headerCount < 0 || headerCount > 200) {
                throw new IOException("Quantidade de headers criptografados inválida.");
            }

            Map<String, List<String>> headers = new LinkedHashMap<>();
            for (int index = 0; index < headerCount; index++) {
                String name = readString(input);
                int valueCount = input.readInt();
                if (valueCount < 0 || valueCount > 100) {
                    throw new IOException("Quantidade de valores de header inválida.");
                }

                java.util.ArrayList<String> values = new java.util.ArrayList<>(valueCount);
                for (int valueIndex = 0; valueIndex < valueCount; valueIndex++) {
                    values.add(readString(input));
                }
                headers.put(name, List.copyOf(values));
            }

            if (input.available() != 0) {
                throw new IOException("Dados adicionais no conteúdo criptografado.");
            }
            return Map.copyOf(headers);
        } catch (EOFException exception) {
            throw new IOException("Conteúdo criptografado incompleto.", exception);
        }
    }

    private static void writeString(DataOutputStream output, String value) throws IOException {
        byte[] encoded = value.getBytes(StandardCharsets.UTF_8);
        output.writeInt(encoded.length);
        output.write(encoded);
    }

    private static String readString(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > 1_048_576) {
            throw new IOException("Tamanho de valor de header inválido.");
        }
        byte[] encoded = input.readNBytes(length);
        if (encoded.length != length) {
            throw new EOFException("Valor de header incompleto.");
        }
        return new String(encoded, StandardCharsets.UTF_8);
    }
}
