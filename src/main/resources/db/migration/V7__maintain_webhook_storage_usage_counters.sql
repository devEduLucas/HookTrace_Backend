CREATE TABLE webhook_user_storage_usage (
    user_id BIGINT UNSIGNED NOT NULL,
    event_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
    payload_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_webhook_user_storage_usage PRIMARY KEY (user_id),
    CONSTRAINT fk_webhook_user_storage_usage_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;

-- Backfill existing events before enabling the counter triggers.
INSERT INTO webhook_user_storage_usage (user_id, event_count, payload_bytes)
SELECT endpoint.user_id,
       COUNT(*),
       COALESCE(SUM(event.content_length), 0)
  FROM webhook_events event
  JOIN webhook_endpoints endpoint ON endpoint.id = event.endpoint_id
 GROUP BY endpoint.user_id;

CREATE TRIGGER trg_webhook_events_storage_after_insert
AFTER INSERT ON webhook_events
FOR EACH ROW
INSERT INTO webhook_user_storage_usage (user_id, event_count, payload_bytes)
VALUES (
    (SELECT user_id FROM webhook_endpoints WHERE id = NEW.endpoint_id),
    1,
    NEW.content_length
)
ON DUPLICATE KEY UPDATE
    event_count = event_count + 1,
    payload_bytes = payload_bytes + NEW.content_length,
    updated_at = UTC_TIMESTAMP(6);

CREATE TRIGGER trg_webhook_events_storage_after_delete
AFTER DELETE ON webhook_events
FOR EACH ROW
UPDATE webhook_user_storage_usage
   SET event_count = event_count - 1,
       payload_bytes = payload_bytes - OLD.content_length,
       updated_at = UTC_TIMESTAMP(6)
 WHERE user_id = (
       SELECT user_id FROM webhook_endpoints WHERE id = OLD.endpoint_id
 );
