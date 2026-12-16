ALTER TABLE replay_attempts
    MODIFY COLUMN destination_url VARCHAR(8192) NOT NULL;
