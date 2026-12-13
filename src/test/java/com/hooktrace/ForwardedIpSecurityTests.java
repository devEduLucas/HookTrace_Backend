package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Exercises the real embedded server: MockMvc does not run Tomcat's RemoteIpValve.
 * The test proxy allowlist deliberately excludes loopback, so a direct local client
 * cannot make X-Forwarded-For override the socket peer address.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "server.request.header.forwarded.strategy=web-server",
                "server.tomcat.remoteip.internal-proxies=192.0.2.10/32"
        }
)
class ForwardedIpSecurityTests {

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Value("${app.jwt.secret}")
    private String jwtSecret;

    @Test
    void untrustedClientCannotChooseItsLoginIpUsingXForwardedFor() throws Exception {
        String spoofedIp = "203.0.113.77";
        String email = UUID.randomUUID() + "@hooktrace.test";
        String payload = """
                {"email":"%s","password":"invalid-password"}
                """.formatted(email);

        HttpRequest request = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + port + "/api/v1/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Forwarded-For", spoofedIp)
                .POST(HttpRequest.BodyPublishers.ofString(payload))
                .build();

        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(request, HttpResponse.BodyHandlers.ofString());

        assertEquals(401, response.statusCode());

        // The request connected over 127.0.0.1. Since that peer is not on the
        // configured proxy allowlist, the forged X-Forwarded-For must be ignored.
        assertEquals(1, countBucket("127.0.0.1"));
        assertEquals(0, countBucket(spoofedIp));
    }

    private int countBucket(String ipAddress) throws Exception {
        return jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM auth_rate_limits WHERE bucket_hash = ?",
                Integer.class,
                bucketHash("login-ip", ipAddress)
        );
    }

    private String bucketHash(String scope, String identifier) throws Exception {
        Mac derivation = Mac.getInstance("HmacSHA256");
        derivation.init(new SecretKeySpec(jwtSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] key = derivation.doFinal(
                "hooktrace:auth-rate-limiter:v1".getBytes(StandardCharsets.UTF_8));

        Mac bucket = Mac.getInstance("HmacSHA256");
        bucket.init(new SecretKeySpec(key, "HmacSHA256"));
        return HexFormat.of().formatHex(bucket.doFinal(
                (scope + ":" + identifier).getBytes(StandardCharsets.UTF_8)));
    }
}
