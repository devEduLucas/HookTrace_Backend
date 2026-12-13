CREATE TABLE users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name VARCHAR(120) NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_users PRIMARY KEY (id),
    CONSTRAINT uk_users_email UNIQUE (email)
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE webhook_endpoints (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    description VARCHAR(500) NULL,
    public_token_hash BINARY(32) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    destination_url VARCHAR(2048) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_webhook_endpoints PRIMARY KEY (id),
    CONSTRAINT uk_webhook_endpoints_token_hash UNIQUE (public_token_hash),
    CONSTRAINT fk_webhook_endpoints_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE,
    INDEX idx_webhook_endpoints_user (user_id)
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE webhook_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    endpoint_id BIGINT UNSIGNED NOT NULL,
    http_method VARCHAR(16) NOT NULL,
    headers JSON NULL,
    query_parameters JSON NULL,
    payload MEDIUMBLOB NULL,
    content_type VARCHAR(255) NULL,
    content_length BIGINT UNSIGNED NOT NULL DEFAULT 0,
    received_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_webhook_events PRIMARY KEY (id),
    CONSTRAINT fk_webhook_events_endpoint
        FOREIGN KEY (endpoint_id) REFERENCES webhook_endpoints (id)
        ON DELETE CASCADE,
    INDEX idx_webhook_events_endpoint_received (endpoint_id, received_at)
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE replay_attempts (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    event_id BIGINT UNSIGNED NOT NULL,
    destination_url VARCHAR(2048) NOT NULL,
    response_status SMALLINT UNSIGNED NULL,
    response_headers JSON NULL,
    response_body MEDIUMBLOB NULL,
    duration_ms BIGINT UNSIGNED NULL,
    successful BOOLEAN NOT NULL DEFAULT FALSE,
    error_code VARCHAR(80) NULL,
    error_message VARCHAR(1000) NULL,
    attempted_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_replay_attempts PRIMARY KEY (id),
    CONSTRAINT fk_replay_attempts_event
        FOREIGN KEY (event_id) REFERENCES webhook_events (id)
        ON DELETE CASCADE,
    INDEX idx_replay_attempts_event_attempted (event_id, attempted_at)
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;
