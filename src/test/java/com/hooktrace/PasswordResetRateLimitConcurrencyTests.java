package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "app.security.password-reset.account.max-requests=3",
        "app.security.password-reset.ip.max-requests=3"
})
@AutoConfigureMockMvc
class PasswordResetRateLimitConcurrencyTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void shouldNotExceedPasswordResetQuotaWhenRequestsArriveConcurrently() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Rate limit test","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String clientIp = "198.51.100.73";
        int requestCount = 10;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch ready = new CountDownLatch(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();

        try {
            for (int index = 0; index < requestCount; index++) {
                results.add(executor.submit(() -> {
                    ready.countDown();
                    if (!start.await(5, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Concurrent password-reset test did not start.");
                    }
                    return mockMvc.perform(post("/api/v1/auth/password/forgot")
                                    .with(request -> {
                                        request.setRemoteAddr(clientIp);
                                        return request;
                                    })
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("""
                                            {"email":"%s"}
                                            """.formatted(email)))
                            .andReturn()
                            .getResponse()
                            .getStatus();
                }));
            }

            assertTrue(ready.await(5, TimeUnit.SECONDS), "All password-reset requests should be ready.");
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> result : results) {
                statuses.add(result.get(30, TimeUnit.SECONDS));
            }

            assertEquals(3, statuses.stream().filter(status -> status == 202).count(), statuses.toString());
            assertEquals(7, statuses.stream().filter(status -> status == 429).count(), statuses.toString());
        } finally {
            start.countDown();
            executor.shutdownNow();
        }
    }
}
