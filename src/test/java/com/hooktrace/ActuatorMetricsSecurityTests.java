package com.hooktrace;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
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

        mockMvc.perform(get("/actuator/metrics")
                        .header("Authorization", "Bearer not-a-valid-operator-token"))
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
    void shouldKeepOtherActuatorEndpointsClosedEvenWhenMetricsAreExposed() throws Exception {
        mockMvc.perform(get("/actuator/beans")
                        .with(httpBasic(
                                "test-metrics-operator",
                                "test-metrics-operator-password-32-bytes-minimum")))
                .andExpect(status().isForbidden());
    }
}
