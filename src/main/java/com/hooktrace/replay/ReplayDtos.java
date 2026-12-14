package com.hooktrace.replay;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import jakarta.validation.constraints.Size;

public final class ReplayDtos {

    private ReplayDtos() {
    }

    public record ReplayRequest(@Size(max = 2048) String destinationUrl) {
    }

    public record ReplayAttemptResponse(
            long id,
            long eventId,
            String destinationUrl,
            Integer responseStatus,
            Map<String, List<String>> responseHeaders,
            String responseBodyBase64,
            int responseBodyLength,
            boolean responseBodyTruncated,
            long durationMs,
            boolean successful,
            String errorCode,
            String errorMessage,
            Instant attemptedAt
    ) {
        static ReplayAttemptResponse from(ReplayAttemptRepository.ReplayAttemptRow row) {
            byte[] body = row.responseBody() == null ? new byte[0] : row.responseBody();
            return new ReplayAttemptResponse(
                    row.id(),
                    row.eventId(),
                    row.destinationUrl(),
                    row.responseStatus(),
                    row.responseHeaders(),
                    java.util.Base64.getEncoder().encodeToString(body),
                    body.length,
                    row.responseBodyTruncated(),
                    row.durationMs(),
                    row.successful(),
                    row.errorCode(),
                    row.errorMessage(),
                    row.attemptedAt()
            );
        }
    }

    public record ReplayAttemptSummaryResponse(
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
        static ReplayAttemptSummaryResponse from(ReplayAttemptRepository.ReplayAttemptRow row) {
            return new ReplayAttemptSummaryResponse(
                    row.id(),
                    row.eventId(),
                    row.destinationUrl(),
                    row.responseStatus(),
                    row.responseBody() == null ? 0 : row.responseBody().length,
                    row.responseBodyTruncated(),
                    row.durationMs(),
                    row.successful(),
                    row.errorCode(),
                    row.attemptedAt()
            );
        }
    }

    public record ReplayAttemptPageResponse(
            List<ReplayAttemptSummaryResponse> content,
            int page,
            int size,
            long totalElements,
            int totalPages,
            boolean hasNext
    ) {
    }
}
