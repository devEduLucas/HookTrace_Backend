package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;

import com.hooktrace.webhook.QueryStringEncryptionService;
import org.junit.jupiter.api.Test;

class QueryStringEncryptionServiceTests {

    private static final String KEY = "test-query-encryption-key-with-32-bytes-minimum";

    @Test
    void shouldEncryptAndDecryptTheOriginalQueryString() {
        QueryStringEncryptionService encryption = new QueryStringEncryptionService(KEY);
        String query = "source=checkout&api_key=secret-value&ref=a%2Fb";

        byte[] ciphertext = encryption.encrypt(query);

        assertNotEquals(query, new String(ciphertext, StandardCharsets.UTF_8));
        assertEquals(query, encryption.decrypt(ciphertext));
        assertNull(encryption.encrypt(null));
        assertNull(encryption.encrypt(""));
        assertEquals("", encryption.decrypt(null));
    }

    @Test
    void shouldRejectTamperedCiphertext() {
        QueryStringEncryptionService encryption = new QueryStringEncryptionService(KEY);
        byte[] ciphertext = encryption.encrypt("api_key=secret");
        ciphertext[ciphertext.length - 1] ^= 0x01;

        assertThrows(IllegalStateException.class, () -> encryption.decrypt(ciphertext));
    }

    @Test
    void shouldUseFreshNoncesForDifferentEncryptionsOfTheSameQuery() {
        QueryStringEncryptionService encryption = new QueryStringEncryptionService(KEY);
        String query = "token=constant-value";

        byte[] first = encryption.encrypt(query);
        byte[] second = encryption.encrypt(query);

        assertEquals(query, encryption.decrypt(first));
        assertEquals(query, encryption.decrypt(second));
        org.junit.jupiter.api.Assertions.assertFalse(java.util.Arrays.equals(first, second));
    }
}
