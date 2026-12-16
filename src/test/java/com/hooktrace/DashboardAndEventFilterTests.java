package com.hooktrace;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.Timestamp;
import java.time.Instant;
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

@SpringBootTest
@AutoConfigureMockMvc
class DashboardAndEventFilterTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldListEventsAcrossOwnedEndpointsWithFilteringPaginationAndIsolation() throws Exception {
        Account owner = registerAndLogin();
        Account other = registerAndLogin();
        Endpoint payments = createEndpoint(owner.accessToken(), "Pagamentos");
        Endpoint orders = createEndpoint(owner.accessToken(), "Pedidos");
        Endpoint foreign = createEndpoint(other.accessToken(), "Endpoint privado");

        long olderEvent = capturePost(payments.publicToken());
        long newerEvent = capturePut(orders.publicToken());
        long foreignEvent = capturePost(foreign.publicToken());

        Instant from = Instant.parse("2026-05-03T00:00:00Z");
        Instant to = Instant.parse("2026-05-04T00:00:00Z");
        setReceivedAt(olderEvent, from.plusSeconds(10));
        setReceivedAt(newerEvent, from.plusSeconds(20));
        setReceivedAt(foreignEvent, from.plusSeconds(30));

        mockMvc.perform(get("/api/v1/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("from", from.toString())
                        .param("to", to.toString())
                        .param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.totalPages").value(2))
                .andExpect(jsonPath("$.hasNext").value(true))
                .andExpect(jsonPath("$.content[0].id").value(newerEvent))
                .andExpect(jsonPath("$.content[0].endpointId").value(orders.id()))
                .andExpect(jsonPath("$.content[0].endpointName").value("Pedidos"));

        mockMvc.perform(get("/api/v1/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("from", from.toString())
                        .param("to", to.toString())
                        .param("page", "1")
                        .param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].id").value(olderEvent))
                .andExpect(jsonPath("$.content[0].endpointName").value("Pagamentos"))
                .andExpect(jsonPath("$.hasNext").value(false));

        mockMvc.perform(get("/api/v1/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("endpointId", Long.toString(orders.id()))
                        .param("httpMethod", "put"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(newerEvent));

        mockMvc.perform(get("/api/v1/events")
                        .header("Authorization", "Bearer " + other.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(foreignEvent))
                .andExpect(jsonPath("$.content[0].endpointName").value("Endpoint privado"));

        mockMvc.perform(get("/api/v1/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("endpointId", Long.toString(foreign.id())))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldFilterEventsByMethodAndHalfOpenDateRange() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());

        long postAtStart = capturePost(endpoint.publicToken());
        long putInsideRange = capturePut(endpoint.publicToken());
        long postAtEnd = capturePost(endpoint.publicToken());

        Instant from = Instant.parse("2026-04-01T00:00:00Z");
        Instant middle = Instant.parse("2026-04-01T00:00:30Z");
        Instant to = Instant.parse("2026-04-01T00:01:00Z");
        setReceivedAt(postAtStart, from);
        setReceivedAt(putInsideRange, middle);
        setReceivedAt(postAtEnd, to);

        mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id() + "/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("httpMethod", "pOsT")
                        .param("from", from.toString())
                        .param("to", to.toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(postAtStart))
                .andExpect(jsonPath("$.content[0].httpMethod").value("POST"));

        mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id() + "/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("httpMethod", "PUT")
                        .param("from", from.toString())
                        .param("to", to.toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].id").value(putInsideRange));

        mockMvc.perform(get("/api/v1/endpoints/" + endpoint.id() + "/events")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("from", from.toString())
                        .param("to", to.toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));
    }

    @Test
    void shouldRejectInvalidEventFilterRangesMethodsAndPagination() throws Exception {
        Account owner = registerAndLogin();
        Endpoint endpoint = createEndpoint(owner.accessToken());
        String basePath = "/api/v1/endpoints/" + endpoint.id() + "/events";
        String auth = "Bearer " + owner.accessToken();
        String from = "2026-04-01T00:00:00Z";
        String to = "2026-04-02T00:00:00Z";

        mockMvc.perform(get(basePath).header("Authorization", auth).param("from", from))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth).param("to", to))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth).param("from", from).param("to", from))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth)
                        .param("from", from).param("to", "2026-07-01T00:00:00Z"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth)
                        .param("from", from).param("to", to).param("httpMethod", "P@ST"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth).param("page", "-1"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth).param("size", "0"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get(basePath).header("Authorization", auth).param("size", "101"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldAggregateDashboardWithinTheRequestedPeriodAndIsolateOwners() throws Exception {
        Account owner = registerAndLogin();
        Account other = registerAndLogin();
        Endpoint ownerEndpoint = createEndpoint(owner.accessToken());
        Endpoint otherEndpoint = createEndpoint(other.accessToken());

        long firstOwnerEvent = capturePost(ownerEndpoint.publicToken());
        long secondOwnerEvent = capturePut(ownerEndpoint.publicToken());
        long otherEvent = capturePost(otherEndpoint.publicToken());

        Instant firstDay = Instant.parse("2026-05-03T12:00:00Z");
        Instant secondDay = Instant.parse("2026-05-04T00:00:00Z");
        setReceivedAt(firstOwnerEvent, firstDay);
        setReceivedAt(secondOwnerEvent, secondDay);
        setReceivedAt(otherEvent, firstDay);

        String from = "2026-05-03T00:00:00Z";
        String to = "2026-05-05T00:00:00Z";

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + owner.accessToken())
                        .param("from", from)
                        .param("to", to))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totals.endpoints").value(1))
                .andExpect(jsonPath("$.totals.events").value(2))
                .andExpect(jsonPath("$.eventsByDay.length()").value(2))
                .andExpect(jsonPath("$.eventsByDay[0].date").value("2026-05-03"))
                .andExpect(jsonPath("$.eventsByDay[0].total").value(1))
                .andExpect(jsonPath("$.eventsByDay[1].date").value("2026-05-04"))
                .andExpect(jsonPath("$.eventsByDay[1].total").value(1))
                .andExpect(jsonPath("$.recentEvents.length()").value(2));

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + other.accessToken())
                        .param("from", from)
                        .param("to", to))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totals.endpoints").value(1))
                .andExpect(jsonPath("$.totals.events").value(1))
                .andExpect(jsonPath("$.recentEvents[0].id").value(otherEvent));
    }

    @Test
    void shouldValidateDashboardPeriodLimitsAndFutureDates() throws Exception {
        Account owner = registerAndLogin();
        String auth = "Bearer " + owner.accessToken();

        Instant to = Instant.now().minusSeconds(120);
        Instant exactlyNinetyDaysBefore = to.minusSeconds(90L * 24 * 60 * 60);
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", auth)
                        .param("from", exactlyNinetyDaysBefore.toString())
                        .param("to", to.toString()))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", auth)
                        .param("from", exactlyNinetyDaysBefore.minusSeconds(1).toString())
                        .param("to", to.toString()))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", auth)
                        .param("from", to.toString())
                        .param("to", to.toString()))
                .andExpect(status().isBadRequest());

        Instant future = Instant.now().plusSeconds(120);
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", auth)
                        .param("from", Instant.now().minusSeconds(60).toString())
                        .param("to", future.toString()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldReturnZeroDashboardForAnAccountWithoutEndpointsOrEvents() throws Exception {
        Account owner = registerAndLogin();
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + owner.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totals.endpoints").value(0))
                .andExpect(jsonPath("$.totals.events").value(0))
                .andExpect(jsonPath("$.totals.replayAttempts").value(0))
                .andExpect(jsonPath("$.eventsByDay.length()").value(
                        org.hamcrest.Matchers.allOf(
                                org.hamcrest.Matchers.greaterThanOrEqualTo(7),
                                org.hamcrest.Matchers.lessThanOrEqualTo(8)
                        )))
                .andExpect(jsonPath("$.recentEvents").isEmpty())
                .andExpect(jsonPath("$.recentReplays").isEmpty());
    }

    private Account registerAndLogin() throws Exception {
        String email = UUID.randomUUID() + "@hooktrace.test";
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"Dashboard Test","email":"%s","password":"senha-segura"}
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
        return createEndpoint(accessToken, "Dashboard endpoint");
    }

    private Endpoint createEndpoint(String accessToken, String name) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/endpoints")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"" + name + "\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String body = result.getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(body, "$.id")).longValue();
        String captureUrl = JsonPath.read(body, "$.captureUrl");
        return new Endpoint(id, captureUrl.substring(captureUrl.lastIndexOf('/') + 1));
    }

    private long capturePost(String publicToken) throws Exception {
        String body = mockMvc.perform(post("/api/v1/ingest/" + publicToken)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("post"))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.eventId")).longValue();
    }

    private long capturePut(String publicToken) throws Exception {
        String body = mockMvc.perform(put("/api/v1/ingest/" + publicToken)
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("put"))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(body, "$.eventId")).longValue();
    }

    private void setReceivedAt(long eventId, Instant receivedAt) {
        jdbcTemplate.update(
                "UPDATE webhook_events SET received_at = ? WHERE id = ?",
                Timestamp.from(receivedAt),
                eventId
        );
    }

    private record Account(String accessToken) {
    }

    private record Endpoint(long id, String publicToken) {
    }
}
