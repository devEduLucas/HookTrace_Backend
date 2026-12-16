package com.hooktrace.replay;

import java.sql.PreparedStatement;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.hooktrace.webhook.QueryStringMasker;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

@Repository
public class ReplayAttemptRepository {

    private static final TypeReference<Map<String, List<String>>> HEADERS_TYPE = new TypeReference<>() {
    };

    private final JdbcTemplate jdbcTemplate;
    private final JsonMapper jsonMapper;

    public ReplayAttemptRepository(JdbcTemplate jdbcTemplate, JsonMapper jsonMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.jsonMapper = jsonMapper;
    }

    public long save(NewReplayAttempt attempt) {
        KeyHolder keyHolder = new GeneratedKeyHolder();
        String headersJson = serializeHeaders(attempt.responseHeaders());

        jdbcTemplate.update(connection -> {
            PreparedStatement statement = connection.prepareStatement("""
                    INSERT INTO replay_attempts (
                        event_id,
                        destination_url,
                        response_status,
                        response_headers,
                        response_body,
                        response_body_truncated,
                        duration_ms,
                        successful,
                        error_code,
                        error_message,
                        attempted_at
                    )
                    VALUES (?, ?, ?, CAST(? AS JSON), ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(6))
                    """, Statement.RETURN_GENERATED_KEYS);
            statement.setLong(1, attempt.eventId());
            statement.setString(2, attempt.destinationUrl());
            if (attempt.responseStatus() == null) {
                statement.setNull(3, Types.SMALLINT);
            } else {
                statement.setInt(3, attempt.responseStatus());
            }
            statement.setString(4, headersJson);
            statement.setBytes(5, attempt.responseBody());
            statement.setBoolean(6, attempt.responseBodyTruncated());
            statement.setLong(7, attempt.durationMs());
            statement.setBoolean(8, attempt.successful());
            statement.setString(9, attempt.errorCode());
            statement.setString(10, attempt.errorMessage());
            return statement;
        }, keyHolder);

        Number id = keyHolder.getKey();
        if (id == null) {
            throw new IllegalStateException("O banco não retornou o ID da tentativa de Replay.");
        }
        return id.longValue();
    }

    public long countByEventAndOwner(long eventId, long ownerId) {
        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*)
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE event.id = ? AND endpoint.user_id = ?
                """, Long.class, eventId, ownerId);
        return count == null ? 0 : count;
    }

    public List<ReplayAttemptSummaryRow> findPageByEventAndOwner(
            long eventId,
            long ownerId,
            int limit,
            long offset
    ) {
        return jdbcTemplate.query("""
                SELECT attempt.id,
                       attempt.event_id,
                       attempt.destination_url,
                       attempt.response_status,
                       COALESCE(OCTET_LENGTH(attempt.response_body), 0) AS response_body_length,
                       attempt.response_body_truncated,
                       attempt.duration_ms,
                       attempt.successful,
                       attempt.error_code,
                       attempt.attempted_at
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE event.id = ? AND endpoint.user_id = ?
                 ORDER BY attempt.attempted_at DESC, attempt.id DESC
                 LIMIT ? OFFSET ?
                """, SUMMARY_ROW_MAPPER, eventId, ownerId, limit, offset);
    }

    public Optional<ReplayAttemptRow> findByIdAndOwner(long attemptId, long ownerId) {
        List<ReplayAttemptRow> rows = jdbcTemplate.query("""
                SELECT attempt.id,
                       attempt.event_id,
                       attempt.destination_url,
                       attempt.response_status,
                       attempt.response_headers,
                       attempt.response_body,
                       attempt.response_body_truncated,
                       attempt.duration_ms,
                       attempt.successful,
                       attempt.error_code,
                       attempt.error_message,
                       attempt.attempted_at
                  FROM replay_attempts attempt
                  JOIN webhook_events event ON event.id = attempt.event_id
                  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
                 WHERE attempt.id = ? AND endpoint.user_id = ?
                """, ROW_MAPPER, attemptId, ownerId);
        return rows.stream().findFirst();
    }

    private String serializeHeaders(Map<String, List<String>> headers) {
        try {
            return jsonMapper.writeValueAsString(headers == null ? Map.of() : headers);
        } catch (Exception exception) {
            throw new IllegalStateException("Não foi possível serializar os headers de resposta do Replay.", exception);
        }
    }

    private Map<String, List<String>> deserializeHeaders(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            return jsonMapper.readValue(json, HEADERS_TYPE);
        } catch (Exception exception) {
            throw new IllegalStateException("Não foi possível ler os headers de resposta do Replay.", exception);
        }
    }

    private final RowMapper<ReplayAttemptSummaryRow> SUMMARY_ROW_MAPPER = (resultSet, rowNumber) -> {
        int status = resultSet.getInt("response_status");
        Integer responseStatus = resultSet.wasNull() ? null : status;
        return new ReplayAttemptSummaryRow(
                resultSet.getLong("id"),
                resultSet.getLong("event_id"),
                QueryStringMasker.maskUrl(resultSet.getString("destination_url")),
                responseStatus,
                resultSet.getInt("response_body_length"),
                resultSet.getBoolean("response_body_truncated"),
                resultSet.getLong("duration_ms"),
                resultSet.getBoolean("successful"),
                resultSet.getString("error_code"),
                resultSet.getTimestamp("attempted_at").toInstant()
        );
    };

    private final RowMapper<ReplayAttemptRow> ROW_MAPPER = (resultSet, rowNumber) -> {
        int status = resultSet.getInt("response_status");
        Integer responseStatus = resultSet.wasNull() ? null : status;
        Timestamp attemptedAt = resultSet.getTimestamp("attempted_at");
        byte[] body = resultSet.getBytes("response_body");
        return new ReplayAttemptRow(
                resultSet.getLong("id"),
                resultSet.getLong("event_id"),
                QueryStringMasker.maskUrl(resultSet.getString("destination_url")),
                responseStatus,
                deserializeHeaders(resultSet.getString("response_headers")),
                body,
                resultSet.getBoolean("response_body_truncated"),
                resultSet.getLong("duration_ms"),
                resultSet.getBoolean("successful"),
                resultSet.getString("error_code"),
                resultSet.getString("error_message"),
                attemptedAt == null ? Instant.EPOCH : attemptedAt.toInstant()
        );
    };

    public record NewReplayAttempt(
            long eventId,
            String destinationUrl,
            Integer responseStatus,
            Map<String, List<String>> responseHeaders,
            byte[] responseBody,
            boolean responseBodyTruncated,
            long durationMs,
            boolean successful,
            String errorCode,
            String errorMessage
    ) {
    }

    public record ReplayAttemptSummaryRow(
            long id,
            long eventId,
            String destinationUrl,
            Integer responseStatus,
            int responseBodyLength,
            boolean responseBodyTruncated,
            long durationMs,
            boolean successful,
            String errorCode,
            Instant attemptedAt
    ) {
    }

    public record ReplayAttemptRow(
            long id,
            long eventId,
            String destinationUrl,
            Integer responseStatus,
            Map<String, List<String>> responseHeaders,
            byte[] responseBody,
            boolean responseBodyTruncated,
            long durationMs,
            boolean successful,
            String errorCode,
            String errorMessage,
            Instant attemptedAt
    ) {
    }
}
