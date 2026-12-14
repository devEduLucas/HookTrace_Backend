package com.hooktrace.security;

import java.net.URI;
import java.util.Arrays;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
public class CorsConfig {

    private static final List<String> API_METHODS = List.of(
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
    );
    private static final List<String> INGESTION_METHODS = List.of(
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
    );

    @Bean
    CorsConfigurationSource corsConfigurationSource(
            @Value("${app.cors.allowed-origins:http://localhost:5173,http://localhost:3000}")
            String configuredOrigins
    ) {
        List<String> origins = Arrays.stream(configuredOrigins.split(","))
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .peek(CorsConfig::validateOrigin)
                .toList();

        if (origins.isEmpty()) {
            throw new IllegalStateException("CORS_ALLOWED_ORIGINS deve informar pelo menos uma origem.");
        }

        CorsConfiguration apiConfiguration = new CorsConfiguration();
        apiConfiguration.setAllowedOrigins(origins);
        apiConfiguration.setAllowedMethods(API_METHODS);
        apiConfiguration.setAllowedHeaders(List.of(
                "Authorization", "Content-Type", "Accept", "X-Requested-With"
        ));
        apiConfiguration.setExposedHeaders(List.of("Retry-After"));
        apiConfiguration.setAllowCredentials(true);
        apiConfiguration.setMaxAge(3600L);

        CorsConfiguration ingestionConfiguration = new CorsConfiguration();
        ingestionConfiguration.setAllowedOrigins(origins);
        ingestionConfiguration.setAllowedMethods(INGESTION_METHODS);
        ingestionConfiguration.setAllowedHeaders(List.of(
                "Content-Type", "Accept", "X-Requested-With"
        ));
        ingestionConfiguration.setAllowCredentials(false);
        ingestionConfiguration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/v1/ingest/**", ingestionConfiguration);
        source.registerCorsConfiguration("/**", apiConfiguration);
        return source;
    }

    private static void validateOrigin(String origin) {
        if (origin.contains("*")) {
            throw new IllegalStateException(
                    "CORS_ALLOWED_ORIGINS deve conter origens explícitas; curingas não são permitidos."
            );
        }

        URI uri;
        try {
            uri = URI.create(origin);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("Origem CORS inválida.", exception);
        }

        boolean validScheme = "http".equalsIgnoreCase(uri.getScheme())
                || "https".equalsIgnoreCase(uri.getScheme());
        boolean validOrigin = validScheme
                && uri.getHost() != null
                && uri.getUserInfo() == null
                && (uri.getPath() == null || uri.getPath().isEmpty())
                && uri.getQuery() == null
                && uri.getFragment() == null;

        if (!validOrigin) {
            throw new IllegalStateException("CORS_ALLOWED_ORIGINS contém uma origem inválida.");
        }
    }
}
