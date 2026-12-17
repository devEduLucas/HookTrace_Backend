package com.hooktrace.security;

import java.net.URI;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import jakarta.annotation.PostConstruct;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Fails fast when production is selected but critical security and delivery
 * settings are still using development defaults or insecure fallbacks.
 *
 * Values are never included in validation messages because they may be secrets.
 */
@Component
public class ProductionConfigurationValidator {

    private final Environment environment;

    public ProductionConfigurationValidator(Environment environment) {
        this.environment = environment;
    }

    @PostConstruct
    public void validateAtStartup() {
        String profile = environment.getProperty("app.environment", "local");
        if ("production".equalsIgnoreCase(profile) || "prod".equalsIgnoreCase(profile)) {
            validateProductionConfiguration();
        }
    }

    public void validateProductionConfiguration() {
        List<String> errors = new ArrayList<>();

        String jwtSecret = required("JWT_SECRET", errors);
        String ingestionKey = required("INGESTION_ENCRYPTION_KEY", errors);
        String queryKey = required("INGESTION_QUERY_ENCRYPTION_KEY", errors);
        String databaseUrl = required("DB_URL", errors);
        String databaseUsername = required("DB_USERNAME", errors);
        String databasePassword = required("DB_PASSWORD", errors);
        String mailHost = required("MAIL_HOST", errors);
        String mailUsername = required("MAIL_USERNAME", errors);
        String mailPassword = required("MAIL_PASSWORD", errors);
        String mailFrom = required("MAIL_FROM", errors);
        String publicIngestUrl = required("APP_INGEST_BASE_URL", errors);
        String resetUrl = required("PASSWORD_RESET_URL", errors);
        String corsOrigins = required("CORS_ALLOWED_ORIGINS", errors);

        validateDatabaseUrl(databaseUrl, errors);
        validateStrongSecret("JWT_SECRET", jwtSecret, errors);
        validateStrongSecret("INGESTION_ENCRYPTION_KEY", ingestionKey, errors);
        validateStrongSecret("INGESTION_QUERY_ENCRYPTION_KEY", queryKey, errors);
        requireDistinct("JWT_SECRET", jwtSecret, "INGESTION_ENCRYPTION_KEY", ingestionKey, errors);
        requireDistinct("JWT_SECRET", jwtSecret, "INGESTION_QUERY_ENCRYPTION_KEY", queryKey, errors);
        requireDistinct("INGESTION_ENCRYPTION_KEY", ingestionKey,
                "INGESTION_QUERY_ENCRYPTION_KEY", queryKey, errors);

        if ("hooktrace_dev_password".equals(databasePassword)
                || "hooktrace_root_dev_password".equals(databasePassword)) {
            errors.add("DB_PASSWORD não pode usar a credencial de desenvolvimento.");
        }

        if (!Boolean.parseBoolean(environment.getProperty("MAIL_ENABLED", "false"))) {
            errors.add("MAIL_ENABLED deve ser true para permitir recuperação de senha.");
        }
        if (isLoopbackHost(mailHost)) {
            errors.add("MAIL_HOST deve apontar para um servidor SMTP de produção.");
        }
        validatePort("MAIL_PORT", errors);
        validateEmailLike("MAIL_FROM", mailFrom, errors);
        requireTrue("MAIL_SMTP_AUTH", errors);
        requireTrue("MAIL_SMTP_STARTTLS", errors);
        requireTrue("MAIL_SMTP_STARTTLS_REQUIRED", errors);
        requireHttps("APP_INGEST_BASE_URL", publicIngestUrl, errors);
        requireHttps("PASSWORD_RESET_URL", resetUrl, errors);
        validateCorsOrigins(corsOrigins, errors);

        if (Boolean.parseBoolean(environment.getProperty("REPLAY_ALLOW_HTTP", "false"))) {
            errors.add("REPLAY_ALLOW_HTTP deve permanecer false em produção.");
        }
        if (Boolean.parseBoolean(environment.getProperty("REPLAY_ALLOW_PRIVATE_ADDRESSES", "false"))) {
            errors.add("REPLAY_ALLOW_PRIVATE_ADDRESSES deve permanecer false em produção.");
        }

        String managementExposure = environment.getProperty(
                "MANAGEMENT_WEB_EXPOSURE", "health,info");
        boolean metricsExposed = java.util.Arrays.stream(managementExposure.split(","))
                .map(String::trim)
                .anyMatch(endpoint -> "*".equals(endpoint) || "metrics".equalsIgnoreCase(endpoint));
        if (metricsExposed) {
            String operatorUsername = required("MANAGEMENT_METRICS_OPERATOR_USERNAME", errors);
            String operatorPassword = required("MANAGEMENT_METRICS_OPERATOR_PASSWORD", errors);
            if (!operatorUsername.isBlank() && operatorUsername.length() < 3) {
                errors.add("MANAGEMENT_METRICS_OPERATOR_USERNAME deve possuir ao menos 3 caracteres.");
            }
            int operatorPasswordBytes = operatorPassword.getBytes(StandardCharsets.UTF_8).length;
            if (!operatorPassword.isBlank() && operatorPasswordBytes < 32) {
                errors.add("MANAGEMENT_METRICS_OPERATOR_PASSWORD deve possuir pelo menos 32 bytes.");
            }
            if (!operatorPassword.isBlank() && operatorPasswordBytes > 72) {
                errors.add("MANAGEMENT_METRICS_OPERATOR_PASSWORD não pode exceder 72 bytes (limite do BCrypt).");
            }
        }

        String forwardedStrategy = environment.getProperty(
                "SERVER_REQUEST_HEADER_FORWARDED_STRATEGY", "web-server");
        if (!"web-server".equalsIgnoreCase(forwardedStrategy)) {
            errors.add("SERVER_REQUEST_HEADER_FORWARDED_STRATEGY deve ser web-server.");
        }

        if (!errors.isEmpty()) {
            throw new IllegalStateException(
                    "Configuração de produção incompleta ou insegura: " + String.join(" ", errors)
            );
        }
    }

    private String required(String name, List<String> errors) {
        String value = environment.getProperty(name);
        if (value == null || value.isBlank()) {
            errors.add(name + " é obrigatório.");
            return "";
        }
        return value.trim();
    }

    private static void validateDatabaseUrl(String value, List<String> errors) {
        String prefix = "jdbc:mysql://";
        if (value == null || !value.toLowerCase(Locale.ROOT).startsWith(prefix)) {
            errors.add("DB_URL deve usar o driver JDBC do MySQL.");
            return;
        }
        try {
            URI uri = URI.create(value.substring("jdbc:".length()));
            if (uri.getHost() == null || uri.getUserInfo() != null || isLoopbackHost(uri.getHost())) {
                errors.add("DB_URL deve apontar para MySQL remoto, sem credenciais embutidas.");
            }
            String query = uri.getRawQuery() == null ? "" : uri.getRawQuery();
            boolean verifiesIdentity = java.util.Arrays.stream(query.split("&"))
                    .anyMatch(parameter -> parameter.equalsIgnoreCase("sslMode=VERIFY_IDENTITY"));
            if (!verifiesIdentity) {
                errors.add("DB_URL deve exigir TLS com sslMode=VERIFY_IDENTITY.");
            }
        } catch (IllegalArgumentException exception) {
            errors.add("DB_URL deve ser uma URL JDBC MySQL válida.");
        }
    }

    private static boolean isLoopbackHost(String host) {
        if (host == null) {
            return true;
        }
        String normalized = host.toLowerCase(Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        if (normalized.equals("localhost") || normalized.endsWith(".localhost")) {
            return true;
        }
        if (!(normalized.contains(":") || normalized.matches("[0-9.]+"))) {
            return false;
        }
        try {
            return InetAddress.getByName(normalized).isLoopbackAddress();
        } catch (UnknownHostException exception) {
            return true;
        }
    }

    private static boolean isPrivateIpLiteral(String host) {
        if (!(host.contains(":") || host.matches("[0-9.]+"))) {
            return false;
        }
        try {
            InetAddress address = InetAddress.getByName(host);
            return address.isAnyLocalAddress() || address.isLoopbackAddress()
                    || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                    || address.isMulticastAddress();
        } catch (UnknownHostException exception) {
            return true;
        }
    }

    private static void validateStrongSecret(String name, String value, List<String> errors) {
        if (value.getBytes(StandardCharsets.UTF_8).length < 32) {
            errors.add(name + " deve possuir pelo menos 32 bytes.");
        }
    }

    private static void requireDistinct(
            String firstName, String firstValue,
            String secondName, String secondValue,
            List<String> errors
    ) {
        if (!firstValue.isBlank() && firstValue.equals(secondValue)) {
            errors.add(firstName + " e " + secondName + " devem ser segredos independentes.");
        }
    }

    private void requireTrue(String name, List<String> errors) {
        if (!Boolean.parseBoolean(environment.getProperty(name, "false"))) {
            errors.add(name + " deve ser true em produção.");
        }
    }

    private void validatePort(String name, List<String> errors) {
        String port = environment.getProperty(name);
        if (port == null || port.isBlank()) {
            errors.add(name + " deve ser configurada.");
            return;
        }
        try {
            int value = Integer.parseInt(port);
            if (value < 1 || value > 65535) {
                errors.add(name + " deve estar entre 1 e 65535.");
            }
        } catch (NumberFormatException exception) {
            errors.add(name + " deve ser numérica.");
        }
    }

    private static void validateEmailLike(String name, String value, List<String> errors) {
        if (value.isBlank() || !value.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")) {
            errors.add(name + " deve conter um endereço de e-mail válido.");
        }
    }

    private static void requireHttps(String name, String value, List<String> errors) {
        try {
            URI uri = URI.create(value);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                    || uri.getUserInfo() != null || uri.getFragment() != null
                    || isLocalHost(uri.getHost())) {
                errors.add(name + " deve ser uma URL HTTPS pública, sem credenciais ou fragmento.");
            }
        } catch (IllegalArgumentException exception) {
            errors.add(name + " deve ser uma URL HTTPS válida.");
        }
    }

    private static void validateCorsOrigins(String configured, List<String> errors) {
        String[] origins = configured.split(",");
        boolean anyValid = false;
        for (String item : origins) {
            String origin = item.trim();
            if (origin.isEmpty()) {
                continue;
            }
            try {
                URI uri = URI.create(origin);
                boolean valid = "https".equalsIgnoreCase(uri.getScheme())
                        && uri.getHost() != null
                        && uri.getUserInfo() == null
                        && (uri.getPath() == null || uri.getPath().isEmpty())
                        && uri.getQuery() == null
                        && uri.getFragment() == null
                        && !isLocalHost(uri.getHost());
                if (!valid) {
                    errors.add("CORS_ALLOWED_ORIGINS deve conter apenas origens HTTPS públicas.");
                } else {
                    anyValid = true;
                }
            } catch (IllegalArgumentException exception) {
                errors.add("CORS_ALLOWED_ORIGINS contém uma origem inválida.");
            }
        }
        if (!anyValid) {
            errors.add("CORS_ALLOWED_ORIGINS deve conter ao menos uma origem HTTPS pública.");
        }
    }

    private static boolean isLocalHost(String host) {
        String normalized = host.toLowerCase(Locale.ROOT);
        return normalized.equals("localhost")
                || normalized.endsWith(".localhost")
                || normalized.endsWith(".local")
                || normalized.endsWith(".internal")
                || normalized.endsWith(".lan")
                || normalized.equals("127.0.0.1")
                || normalized.equals("::1")
                || isPrivateIpLiteral(normalized);
    }
}
