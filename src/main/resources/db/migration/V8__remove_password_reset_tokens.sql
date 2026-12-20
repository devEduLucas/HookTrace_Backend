-- Password reset is no longer a supported product requirement.
-- V2 created this table; drop it for both new and existing installations.
DROP TABLE IF EXISTS password_reset_tokens;
