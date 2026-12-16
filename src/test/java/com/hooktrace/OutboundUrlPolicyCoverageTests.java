package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.URI;
import java.util.List;

import com.hooktrace.common.security.OutboundUrlPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class OutboundUrlPolicyCoverageTests {

    private final OutboundUrlPolicy policy = new OutboundUrlPolicy(false, false);

    @Test
    void shouldRejectPrivateReservedAndMetadataIpv4Ranges() {
        List<String> blockedHosts = List.of(
                "0.0.0.0",
                "10.0.0.1",
                "100.64.0.1",
                "127.0.0.1",
                "169.254.169.254",
                "172.16.0.1",
                "192.0.2.1",
                "192.168.1.1",
                "198.18.0.1",
                "198.51.100.1",
                "203.0.113.1",
                "224.0.0.1",
                "255.255.255.255"
        );

        for (String host : blockedHosts) {
            assertBadRequest("https://" + host + "/hook");
        }
    }

    @Test
    void shouldRejectLocalAndSpecialPurposeIpv6Ranges() {
        List<String> blockedHosts = List.of(
                "[::]",
                "[::1]",
                "[fc00::1]",
                "[fe80::1]",
                "[2001:db8::1]",
                "[2001:2::1]",
                "[2002:7f00:1::1]"
        );

        for (String host : blockedHosts) {
            assertBadRequest("https://" + host + "/hook");
        }
    }

    @Test
    void shouldRejectMalformedOrAmbiguousUrlComponents() {
        List<String> invalidUrls = List.of(
                "",
                "   ",
                "/relative/path",
                "https:///missing-host",
                "https://example.com:0/hook",
                "https://example.com:70000/hook",
                "https://example.com/hook#fragment",
                "https://user:password@example.com/hook",
                "https://example.com/" + "a".repeat(2049)
        );

        for (String value : invalidUrls) {
            assertThrows(ResponseStatusException.class, () -> policy.validate(value), value);
        }
    }

    @Test
    void shouldRequireExplicitConfigurationToUseHttpAndPrivateAddresses() {
        ResponseStatusException defaultHttp = assertThrows(
                ResponseStatusException.class,
                () -> policy.validate("http://127.0.0.1:8080/hook")
        );
        assertEquals(HttpStatus.BAD_REQUEST, defaultHttp.getStatusCode());

        OutboundUrlPolicy testPolicy = new OutboundUrlPolicy(true, true);
        URI destination = testPolicy.validate("http://127.0.0.1:8080/hook");
        assertEquals("http", destination.getScheme());
        assertEquals("127.0.0.1", destination.getHost());
    }

    private void assertBadRequest(String value) {
        ResponseStatusException exception = assertThrows(
                ResponseStatusException.class,
                () -> policy.validate(value),
                value
        );
        assertEquals(HttpStatus.BAD_REQUEST, exception.getStatusCode(), value);
    }
}
