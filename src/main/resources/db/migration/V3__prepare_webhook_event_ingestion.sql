ALTER TABLE webhook_events
    ADD COLUMN raw_query_string MEDIUMTEXT NULL,
    ADD COLUMN sensitive_headers_ciphertext MEDIUMBLOB NULL;
