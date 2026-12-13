package com.hooktrace.security;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class CorsOriginValidationTests {

    @Test
    void shouldRejectWildcardOrigins() {
        CorsConfig config = new CorsConfig();
        assertThrows(IllegalStateException.class,
                () -> config.corsConfigurationSource("https://*.example.com"));
    }

    @Test
    void shouldRejectOriginsContainingAPath() {
        CorsConfig config = new CorsConfig();
        assertThrows(IllegalStateException.class,
                () -> config.corsConfigurationSource("https://app.example.com/dashboard"));
    }
}
