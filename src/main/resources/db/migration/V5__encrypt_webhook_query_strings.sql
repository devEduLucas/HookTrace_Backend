ALTER TABLE webhook_events
    ADD COLUMN raw_query_ciphertext MEDIUMBLOB NULL
        AFTER raw_query_string;

CREATE TABLE hooktrace_data_migrations (
    migration_key VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    completed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT pk_hooktrace_data_migrations PRIMARY KEY (migration_key)
) ENGINE=InnoDB
  DEFAULT CHARACTER SET=utf8mb4
  COLLATE=utf8mb4_0900_ai_ci;
