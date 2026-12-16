package com.hooktrace;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = {
        "app.replay.allow-http=true",
        "app.replay.allow-private-addresses=true"
})
@AutoConfigureMockMvc
class EndpointDestinationApiTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldSetClearAndProtectTheDefaultReplayDestination() throws Exception {
        Account owner = registerAndLogin();
        Account other = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        String destination = "http://127.0.0.1:45678/hooks/incoming";

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"destinationUrl\":\"" + destination + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.destinationUrl").value(destination));

        mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id())
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.destinationUrl").value(destination));

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + other.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"destinationUrl\":\"http://127.0.0.1:45679/attacker\"}"))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk());

        String storedDestination = jdbcTemplate.queryForObject(
                "SELECT destination_url FROM webhook_endpoints WHERE id = ?",
                String.class,
                endpoint.id()
        );
        org.junit.jupiter.api.Assertions.assertNull(storedDestination);

        String captured = mockMvc.perform(post("/api/v1/ingest/" + endpoint.publicToken()))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        long eventId = ((Number) JsonPath.read(captured, "$.eventId")).longValue();

        mockMvc.perform(post("/api/v1/events/" + eventId + "/replay")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.successful").value(false))
                .andExpect(jsonPath("$.errorCode").value("REPLAY_PREPARATION_FAILED"));
    }

    @Test
    void shouldRejectInvalidDefaultDestinationsAtTheEndpointRoute() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"destinationUrl":"http://localhost:8080/internal"}
                                """))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/endpoints/" + endpoint.id() + "/destination")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"destinationUrl\":\"relative/path\"}"))
                .andExpect(status().isBadRequest());
    }

    private Account registerAndLogin() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Destination Test","email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isCreated());

        String body = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"senha-segura"}
                                """.formatted(email)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return new Account(JsonPath.read(body, "$.accessToken"));
    }

    private Endpoint createEndpoint(String accessToken) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Destination endpoint\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();
        String captureUrl = JsonPath.read(body, "$.captureUrl");
        return new Endpoint(id, captureUrl.substring(captureUrl.lastIndexOf('/') + 1));
    }

    private record Account(String accessToken) {
    }

    private record Endpoint(long id, String publicToken) {
    }
}
