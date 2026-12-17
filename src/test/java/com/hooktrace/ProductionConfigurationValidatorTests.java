package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.hooktrace.security.ProductionConfigurationValidator;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class ProductionConfigurationValidatorTests {

    @Test
    void shouldAcceptACompleteProductionConfiguration() {
        assertDoesNotThrow(() -> validator(validEnvironment()).validateProductionConfiguration());
    }

    @Test
    void shouldRejectMissingOrReusedEncryptionKeysAndDisabledMail() {
        MockEnvironment environment = validEnvironment()
                .withProperty("INGESTION_QUERY_ENCRYPTION_KEY", "")
                .withProperty("INGESTION_ENCRYPTION_KEY", "production-jwt-secret-independent-key-000000000")
                .withProperty("MAIL_ENABLED", "false");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("INGESTION_QUERY_ENCRYPTION_KEY"));
        assertTrue(exception.getMessage().contains("MAIL_ENABLED"));
        assertTrue(!exception.getMessage().contains("production-jwt-secret-independent-key"));
    }

    @Test
    void shouldAllowPrivateNetworkDatabaseHostsWhenTlsIdentityIsVerified() {
        MockEnvironment environment = validEnvironment()
                .withProperty("DB_URL",
                        "jdbc:mysql://10.20.30.40:3306/hooktrace?sslMode=VERIFY_IDENTITY");

        assertDoesNotThrow(() -> validator(environment).validateProductionConfiguration());
    }

    @Test
    void shouldRejectLoopbackDatabaseHostsEvenWhenTlsIsConfigured() {
        MockEnvironment environment = validEnvironment()
                .withProperty("DB_URL",
                        "jdbc:mysql://[::1]:3306/hooktrace?sslMode=VERIFY_IDENTITY");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("DB_URL"));
    }

    @Test
    void shouldRejectDatabaseConnectionsWithoutVerifiedTls() {
        MockEnvironment environment = validEnvironment()
                .withProperty("DB_URL",
                        "jdbc:mysql://db.example.com:3306/hooktrace?sslMode=REQUIRED");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("DB_URL"));
        assertTrue(!exception.getMessage().contains("production-database-password"));
    }

    @Test
    void shouldRequireDedicatedStrongOperatorCredentialsBeforeExposingActuatorMetrics() {
        MockEnvironment environment = validEnvironment()
                .withProperty("MANAGEMENT_WEB_EXPOSURE", "health,info,metrics");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("MANAGEMENT_METRICS_OPERATOR_USERNAME"));
        assertTrue(exception.getMessage().contains("MANAGEMENT_METRICS_OPERATOR_PASSWORD"));

        assertDoesNotThrow(() -> validator(environment
                .withProperty("MANAGEMENT_METRICS_OPERATOR_USERNAME", "metrics-operator")
                .withProperty("MANAGEMENT_METRICS_OPERATOR_PASSWORD",
                        "dedicated-metrics-operator-password-32-bytes-minimum"))
                .validateProductionConfiguration());
    }

    @Test
    void shouldRejectMetricsOperatorPasswordLongerThanBcryptInputLimit() {
        MockEnvironment environment = validEnvironment()
                .withProperty("MANAGEMENT_WEB_EXPOSURE", "health,info,metrics")
                .withProperty("MANAGEMENT_METRICS_OPERATOR_USERNAME", "metrics-operator")
                .withProperty("MANAGEMENT_METRICS_OPERATOR_PASSWORD", "x".repeat(73));

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("72 bytes"));
    }

    @Test
    void shouldRequireDedicatedOperatorCredentialsWhenWildcardExposesActuator() {
        MockEnvironment environment = validEnvironment()
                .withProperty("MANAGEMENT_WEB_EXPOSURE", "*")
                .withProperty("MANAGEMENT_METRICS_OPERATOR_USERNAME", "metrics-operator")
                .withProperty("MANAGEMENT_METRICS_OPERATOR_PASSWORD", "short");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("MANAGEMENT_METRICS_OPERATOR_PASSWORD"));

        assertDoesNotThrow(() -> validator(environment
                .withProperty("MANAGEMENT_METRICS_OPERATOR_PASSWORD",
                        "dedicated-metrics-operator-password-32-bytes-minimum"))
                .validateProductionConfiguration());
    }

    @Test
    void shouldRejectInsecureCorsAndReplaySettings() {
        MockEnvironment environment = validEnvironment()
                .withProperty("CORS_ALLOWED_ORIGINS", "http://localhost:5173")
                .withProperty("REPLAY_ALLOW_PRIVATE_ADDRESSES", "true");

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> validator(environment).validateProductionConfiguration()
        );
        assertTrue(exception.getMessage().contains("CORS_ALLOWED_ORIGINS"));
        assertTrue(exception.getMessage().contains("REPLAY_ALLOW_PRIVATE_ADDRESSES"));
    }

    private static ProductionConfigurationValidator validator(MockEnvironment environment) {
        return new ProductionConfigurationValidator(environment);
    }

    private static MockEnvironment validEnvironment() {
        return new MockEnvironment()
                .withProperty("DB_URL",
                        "jdbc:mysql://db.example.com:3306/hooktrace?sslMode=VERIFY_IDENTITY")
                .withProperty("DB_USERNAME", "hooktrace")
                .withProperty("JWT_SECRET", "production-jwt-secret-000000000000000000000000")
                .withProperty("INGESTION_ENCRYPTION_KEY", "production-header-encryption-key-000000000000")
                .withProperty("INGESTION_QUERY_ENCRYPTION_KEY", "production-query-encryption-key-000000000000")
                .withProperty("DB_PASSWORD", "production-database-password")
                .withProperty("MAIL_ENABLED", "true")
                .withProperty("MAIL_HOST", "smtp.example.com")
                .withProperty("MAIL_PORT", "587")
                .withProperty("MAIL_USERNAME", "mailer")
                .withProperty("MAIL_PASSWORD", "production-mail-password")
                .withProperty("MAIL_FROM", "no-reply@example.com")
                .withProperty("MAIL_SMTP_AUTH", "true")
                .withProperty("MAIL_SMTP_STARTTLS", "true")
                .withProperty("MAIL_SMTP_STARTTLS_REQUIRED", "true")
                .withProperty("APP_INGEST_BASE_URL", "https://api.example.com/api/v1/ingest")
                .withProperty("PASSWORD_RESET_URL", "https://app.example.com/reset-password")
                .withProperty("CORS_ALLOWED_ORIGINS", "https://app.example.com,https://admin.example.com")
                .withProperty("REPLAY_ALLOW_HTTP", "false")
                .withProperty("REPLAY_ALLOW_PRIVATE_ADDRESSES", "false")
                .withProperty("SERVER_REQUEST_HEADER_FORWARDED_STRATEGY", "web-server");
    }
}
