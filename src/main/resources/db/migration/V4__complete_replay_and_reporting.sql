ALTER TABLE replay_attempts
    ADD COLUMN response_body_truncated BOOLEAN NOT NULL DEFAULT FALSE
        AFTER response_body;

CREATE INDEX idx_webhook_events_received_at
    ON webhook_events (received_at, id);

CREATE INDEX idx_replay_attempts_attempted_at
    ON replay_attempts (attempted_at, id);
