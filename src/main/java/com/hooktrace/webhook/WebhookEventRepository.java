package com.hooktrace.webhook;

import java.sql.PreparedStatement;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

@Repository
public class WebhookEventRepository {

    private static final TypeReference<Map<String, List<String>>> HEADERS_TYPE = new TypeReference<>() {};

    private final JdbcTemplate jdbcTemplate;
    private final JsonMapper jsonMapper;

    public WebhookEventRepository(JdbcTemplate jdbcTemplate, JsonMapper jsonMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.jsonMapper = jsonMapper;
    }

    public long save(NewWebhookEvent event) {
        String headersJson = serializeHeaders(event.headers());
        KeyHolder keyHolder = new GeneratedKeyHolder();

        jdbcTemplate.update(connection -> {
            PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO webhook_events (
                        endpoint_id,
                        http_method,
                        headers,
                        query_parameters,
                        raw_query_string,
                        raw_query_ciphertext,
                        sensitive_headers_ciphertext,
                        payload,
                        content_type,
                        content_length,
                        received_at
                    )
                    VALUES (?, ?, CAST(? AS JSON), NULL, NULL, ?, ?, ?, ?, ?, UTC_TIMESTAMP(6))
                    """, Statement.RETURN_GENERATED_KEYS);
            statement.setLong(1, event.endpointId());
            statement.setString(2, event.httpMethod());
            statement.setString(3, headersJson);
            statement.setBytes(4, event.rawQueryCiphertext());
            statement.setBytes(5, event.sensitiveHeadersCiphertext());
            statement.setBytes(6, event.payload());
            statement.setString(7, event.contentType());
            statement.setLong(8, event.contentLength());
            return statement;
        }, keyHolder);

        Number generatedId = keyHolder.getKey();
        if (generatedId == null) {
            throw new IllegalStateException("O banco não retornou o ID do evento recebido.");
        }
        return generatedId.longValue();
    }

    /**
     * Reads the transactionally maintained aggregate instead of scanning all
     * webhook events on every ingestion request.
     */
    public StorageUsage findStorageUsageByOwner(long ownerId) {
        List<StorageUsage> rows = jdbcTemplate.query("""
                SELECT event_count, payload_bytes
                  FROM webhook_user_storage_usage
                 WHERE user_id = ?
                """, (resultSet, rowNumber) -> new StorageUsage(
                resultSet.getLong("event_count"),
                resultSet.getLong("payload_bytes")
        ), ownerId);
        return rows.isEmpty() ? new StorageUsage(0, 0) : rows.getFirst();
    }

    /**
     * Deletes the endpoint's events while the endpoint row still exists, so
     * the storage-accounting delete trigger can resolve the owning user.
     * Replay attempts are removed by the event foreign-key cascade.
     */
    public int deleteAllByEndpointId(long endpointId) {
        return jdbcTemplate.update("DELETE FROM webhook_events WHERE endpoint_id = ?", endpointId);
    }

    public Instant findReceivedAt(long eventId) {
        Timestamp timestamp = jdbcTemplate.queryForObject(
                "SELECT received_at FROM webhook_events WHERE id = ?",
                Timestamp.class,
                eventId
        );
        if (timestamp == null) {
            throw new IllegalStateException("O evento salvo não foi encontrado.");
        }
        return timestamp.toInstant();
    }

    public long countByEndpointAndOwner(
            long endpointId,
            long ownerId,
            String httpMethod,
            Instant from,
            Instant to
    ) {
        SqlFilter filter = buildFilter(httpMethod, from, to);
        List<Object> parameters = baseParameters(endpointId, ownerId);
        parameters.addAll(filter.parameters());
        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.id = ? AND endpoint.user_id = ?
                """ + filter.sql(), Long.class, parameters.toArray());
        return count == null ? 0 : count;
    }

    public List<EventSummaryRow> findPageByEndpointAndOwner(
            long endpointId,
            long ownerId,
            String httpMethod,
            Instant from,
            Instant to,
            int limit,
            long offset
    ) {
        SqlFilter filter = buildFilter(httpMethod, from, to);
        List<Object> parameters = baseParameters(endpointId, ownerId);
        parameters.addAll(filter.parameters());
        parameters.add(limit);
        parameters.add(offset);
        return jdbcTemplate.query("""
                SELECT event.id,
                       event.endpoint_id,
                       endpoint.name AS endpoint_name,
                       event.http_method,
                       event.content_type,
                       event.content_length,
                       event.received_at
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.id = ? AND endpoint.user_id = ?
                """ + filter.sql() + """
                 ORDER BY event.received_at DESC, event.id DESC
                 LIMIT ? OFFSET ?
                """, SUMMARY_ROW_MAPPER, parameters.toArray());
    }

    /**
     * Owner-wide event count with optional endpoint, method and time filters.
     * The owner predicate is always applied before any user-supplied filter.
     */
    public long countByOwner(
            long ownerId,
            Long endpointId,
            String httpMethod,
            Instant from,
            Instant to
    ) {
        SqlFilter filter = buildFilter(httpMethod, from, to);
        List<Object> parameters = new ArrayList<>();
        parameters.add(ownerId);
        String endpointClause = "";
        if (endpointId != null) {
            endpointClause = " AND event.endpoint_id = ?";
            parameters.add(endpointId);
        }
        parameters.addAll(filter.parameters());
        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                """ + endpointClause + filter.sql(), Long.class, parameters.toArray());
        return count == null ? 0 : count;
    }

    /**
     * Owner-wide, stable newest-first event page. Endpoint names are included
     * so a global history screen can identify the source of each event.
     */
    public List<EventSummaryRow> findPageByOwner(
            long ownerId,
            Long endpointId,
            String httpMethod,
            Instant from,
            Instant to,
            int limit,
            long offset
    ) {
        SqlFilter filter = buildFilter(httpMethod, from, to);
        List<Object> parameters = new ArrayList<>();
        parameters.add(ownerId);
        String endpointClause = "";
        if (endpointId != null) {
            endpointClause = " AND event.endpoint_id = ?";
            parameters.add(endpointId);
        }
        parameters.addAll(filter.parameters());
        parameters.add(limit);
        parameters.add(offset);
        return jdbcTemplate.query("""
                SELECT event.id,
                       event.endpoint_id,
                       endpoint.name AS endpoint_name,
                       event.http_method,
                       event.content_type,
                       event.content_length,
                       event.received_at
                  FROM webhook_events event
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE endpoint.user_id = ?
                """ + endpointClause + filter.sql() + """
                 ORDER BY event.received_at DESC, event.id DESC
                 LIMIT ? OFFSET ?
                """, SUMMARY_ROW_MAPPER, parameters.toArray());
    }

    private static SqlFilter buildFilter(String httpMethod, Instant from, Instant to) {
        StringBuilder sql = new StringBuilder();
        List<Object> parameters = new ArrayList<>();
        if (httpMethod != null) {
            sql.append(" AND event.http_method = ?");
            parameters.add(httpMethod);
        }
        if (from != null) {
            sql.append(" AND event.received_at >= ?");
            parameters.add(Timestamp.from(from));
        }
        if (to != null) {
            sql.append(" AND event.received_at < ?");
            parameters.add(Timestamp.from(to));
        }
        return new SqlFilter(sql.toString(), parameters);
    }

    private static List<Object> baseParameters(long endpointId, long ownerId) {
        List<Object> parameters = new ArrayList<>();
        parameters.add(endpointId);
        parameters.add(ownerId);
        return parameters;
    }

    private record SqlFilter(String sql, List<Object> parameters) {
    }

    public java.util.Optional<EventDetailRow> findByIdAndOwner(long eventId, long ownerId) {
        List<EventDetailRow> rows = jdbcTemplate.query("""
                SELECT event.id,
                       event.endpoint_id,
                       event.http_method,
                       event.headers,
                       event.raw_query_string,
                       event.raw_query_ciphertext,
                       event.payload,
                       event.content_type,
                       event.content_length,
                       event.received_at
                FROM webhook_events event
                JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                WHERE event.id = ? AND endpoint.user_id = ?
                """, DETAIL_ROW_MAPPER, eventId, ownerId);
        return rows.stream().findFirst();
    }

    public int deleteByIdAndOwner(long eventId, long ownerId) {
        return jdbcTemplate.update("""
                DELETE FROM webhook_events
                WHERE id = ?
                  AND endpoint_id IN (
                      SELECT id FROM webhook_endpoints WHERE user_id = ?
                  )
                """, eventId, ownerId);
    }

    private String serializeHeaders(Map<String, List<String>> headers) {
        try {
            return jsonMapper.writeValueAsString(headers);
        } catch (Exception exception) {
            throw new IllegalStateException("Não foi possível serializar os headers recebidos.", exception);
        }
    }

    private Map<String, List<String>> deserializeHeaders(String headersJson) {
        if (headersJson == null || headersJson.isBlank()) {
            return Map.of();
        }
        try {
            return jsonMapper.readValue(headersJson, HEADERS_TYPE);
        } catch (Exception exception) {
            throw new IllegalStateException("Não foi possível ler os headers armazenados do evento.", exception);
        }
    }

    private final RowMapper<EventSummaryRow> SUMMARY_ROW_MAPPER = (resultSet, rowNumber) ->
            new EventSummaryRow(
                    resultSet.getLong("id"),
                    resultSet.getLong("endpoint_id"),
                    resultSet.getString("endpoint_name"),
                    resultSet.getString("http_method"),
                    resultSet.getString("content_type"),
                    resultSet.getLong("content_length"),
                    resultSet.getTimestamp("received_at").toInstant()
            );

    private final RowMapper<EventDetailRow> DETAIL_ROW_MAPPER = (resultSet, rowNumber) ->
            new EventDetailRow(
                    resultSet.getLong("id"),
                    resultSet.getLong("endpoint_id"),
                    resultSet.getString("http_method"),
                    deserializeHeaders(resultSet.getString("headers")),
                    resultSet.getString("raw_query_string"),
                    resultSet.getBytes("raw_query_ciphertext"),
                    resultSet.getBytes("payload"),
                    resultSet.getString("content_type"),
                    resultSet.getLong("content_length"),
                    resultSet.getTimestamp("received_at").toInstant()
            );

    public record StorageUsage(long eventCount, long payloadBytes) {
    }

    public record NewWebhookEvent(
            long endpointId,
            String httpMethod,
            Map<String, List<String>> headers,
            byte[] rawQueryCiphertext,
            byte[] sensitiveHeadersCiphertext,
            byte[] payload,
            String contentType,
            long contentLength
    ) {
    }

    public record EventSummaryRow(
            long id,
            long endpointId,
            String endpointName,
            String httpMethod,
            String contentType,
            long contentLength,
            Instant receivedAt
    ) {
    }

    public record EventDetailRow(
            long id,
            long endpointId,
            String httpMethod,
            Map<String, List<String>> headers,
            String rawQueryString,
            byte[] rawQueryCiphertext,
            byte[] payload,
            String contentType,
            long contentLength,
            Instant receivedAt
    ) {
    }
}
