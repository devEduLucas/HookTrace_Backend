ALTER TABLE webhook_events
    ADD COLUMN raw_query_ciphertext MEDIUMBLOB NULL
        AFTER raw_query_string;
