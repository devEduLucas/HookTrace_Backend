package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.hooktrace.common.security.OutboundUrlPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class OutboundUrlPolicyTests {

    private final OutboundUrlPolicy policy = new OutboundUrlPolicy(false, false);

    @Test
    void shouldRejectUnsupportedSchemesAndLocalDestinations() {
        assertThrows(ResponseStatusException.class, () -> policy.validate("file:///etc/passwd"));
        assertThrows(ResponseStatusException.class, () -> policy.validate("http://localhost:8080/hook"));
        assertThrows(ResponseStatusException.class, () -> policy.validate("https://127.0.0.1/hook"));
        assertThrows(ResponseStatusException.class, () -> policy.validate("https://[2002:7f00:1::1]/hook"));
        assertThrows(ResponseStatusException.class, () -> policy.validate("https://[2001:2::1]/hook"));
        assertThrows(ResponseStatusException.class, () -> policy.validate("https://user:pass@example.com/hook"));
    }

    @Test
    void shouldRequireHttpsByDefault() {
        assertThrows(ResponseStatusException.class, () -> policy.validate("http://example.com/hook"));
    }
}
