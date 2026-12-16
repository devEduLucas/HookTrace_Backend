package com.hooktrace.replay;

import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ReplayEventRepository {

    private static final TypeReference<Map<String, List<String>>> HEADERS_TYPE = new TypeReference<>() {
    };

    private final JdbcTemplate jdbcTemplate;
    private final JsonMapper jsonMapper;

    public ReplayEventRepository(JdbcTemplate jdbcTemplate, JsonMapper jsonMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.jsonMapper = jsonMapper;
    }

    public Optional<EventForReplay> findByIdAndOwner(long eventId, long ownerId) {
        List<EventForReplay> rows = jdbcTemplate.query("""
                SELECT event.id,
                       event.endpoint_id,
                       event.http_method,
                       event.headers,
                       event.raw_query_string,
                       event.raw_query_ciphertext,
                       event.sensitive_headers_ciphertext,
                       event.payload,
                       event.content_type,
                       endpoint.destination_url
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE event.id = ? AND endpoint.user_id = ?
                """, (resultSet, rowNumber) -> new EventForReplay(
                resultSet.getLong("id"),
                resultSet.getLong("endpoint_id"),
                resultSet.getString("http_method"),
                readHeaders(resultSet.getString("headers")),
                resultSet.getString("raw_query_string"),
                resultSet.getBytes("raw_query_ciphertext"),
                resultSet.getBytes("sensitive_headers_ciphertext"),
                resultSet.getBytes("payload"),
                resultSet.getString("content_type"),
                resultSet.getString("destination_url")
        ), eventId, ownerId);
        return rows.stream().findFirst();
    }

    private Map<String, List<String>> readHeaders(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            return jsonMapper.readValue(json, HEADERS_TYPE);
        } catch (Exception exception) {
            throw new IllegalStateException("Não foi possível ler os headers do evento para Replay.", exception);
        }
    }

    public record EventForReplay(
            long id,
            long endpointId,
            String httpMethod,
            Map<String, List<String>> headers,
            String rawQueryString,
            byte[] rawQueryCiphertext,
            byte[] sensitiveHeadersCiphertext,
            byte[] payload,
            String contentType,
            String configuredDestinationUrl
    ) {
    }
}
