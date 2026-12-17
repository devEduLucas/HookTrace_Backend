package com.hooktrace;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
        "management.endpoints.web.exposure.include=health,info,metrics",
        "management.metrics.operator.username=test-metrics-operator",
        "management.metrics.operator.password=test-metrics-operator-password-32-bytes-minimum"
})
@AutoConfigureMockMvc
class ActuatorMetricsSecurityTests {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void shouldRejectAnonymousAndRegularApplicationAccessToMetrics() throws Exception {
        mockMvc.perform(get("/actuator/metrics"))
                .andExpect(status().isUnauthorized());

        String applicationToken = createApplicationAccessToken();
        mockMvc.perform(get("/actuator/metrics")
                        .header("Authorization", "Bearer " + applicationToken))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/actuator/metrics")
                        .with(httpBasic("wrong-operator", "test-metrics-operator-password-32-bytes-minimum")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldAllowOnlyDedicatedOperatorBasicAuthentication() throws Exception {
        mockMvc.perform(get("/actuator/metrics")
                        .with(httpBasic(
                                "test-metrics-operator",
                                "test-metrics-operator-password-32-bytes-minimum")))
                .andExpect(status().isOk());
    }

    @Test
    void shouldKeepHealthPublicAndOtherActuatorEndpointsClosed() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                // The test datasource can report DOWN/503 depending on the
                // health contributors, but the endpoint must not challenge auth.
                .andExpect(result -> org.junit.jupiter.api.Assertions.assertNotEquals(
                        401, result.getResponse().getStatus()));

        mockMvc.perform(get("/actuator/info"))
                .andExpect(result -> org.junit.jupiter.api.Assertions.assertNotEquals(
                        401, result.getResponse().getStatus()));

        mockMvc.perform(get("/actuator/beans")
                        .with(httpBasic(
                                "test-metrics-operator",
                                "test-metrics-operator-password-32-bytes-minimum")))
                .andExpect(status().isForbidden());
    }

    private String createApplicationAccessToken() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Metrics Security","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String response = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return JsonPath.read(response, "$.accessToken");
    }
}
