package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.hooktrace.webhook.QueryStringMasker;
import org.junit.jupiter.api.Test;

class QueryStringMaskerTests {

    @Test
    void shouldMaskSensitiveNamesAndPreserveOtherRawQueryParameters() {
        assertEquals(
                "source=checkout&api_key=[REDACTED]&auth%5Ftoken=[REDACTED]&ref=a%2Fb",
                QueryStringMasker.mask("source=checkout&api_key=secret&auth%5Ftoken=abc123&ref=a%2Fb")
        );
    }

    @Test
    void shouldMaskSensitiveValuesInReplayUrlsWithoutChangingTheHostOrPath() {
        assertEquals(
                "https://receiver.example/hooks?api_key=[REDACTED]&source=checkout",
                QueryStringMasker.maskUrl(
                        "https://receiver.example/hooks?api_key=secret&source=checkout")
        );
    }
}
