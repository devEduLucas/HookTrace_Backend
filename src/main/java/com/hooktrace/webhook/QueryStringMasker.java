package com.hooktrace.webhook;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Masks common credential-bearing query parameter names while preserving the
 * raw encoding and order of non-sensitive parameters for event inspection.
 */
public final class QueryStringMasker {

    private static final Pattern SENSITIVE_PARAMETER = Pattern.compile(
            "(?i)(?:auth|authorization|token|secret|signature|sig|hmac|password|passwd|api[-_]?key"
                    + "|access[-_]?key|client[-_]?secret|credential|session|jwt)"
    );
    private static final String REDACTED = "[REDACTED]";

    private QueryStringMasker() {
    }

    public static String mask(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return rawQuery;
        }

        String[] parameters = rawQuery.split("&", -1);
        StringBuilder masked = new StringBuilder(rawQuery.length());
        for (int index = 0; index < parameters.length; index++) {
            if (index > 0) {
                masked.append('&');
            }
            String parameter = parameters[index];
            int separator = parameter.indexOf('=');
            String rawName = separator < 0 ? parameter : parameter.substring(0, separator);
            if (isSensitiveName(rawName)) {
                masked.append(rawName).append('=').append(REDACTED);
            } else {
                masked.append(parameter);
            }
        }
        return masked.toString();
    }

    public static String maskUrl(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        int queryStart = value.indexOf('?');
        if (queryStart < 0) {
            return value;
        }
        int fragmentStart = value.indexOf('#', queryStart);
        String rawQuery = fragmentStart < 0
                ? value.substring(queryStart + 1)
                : value.substring(queryStart + 1, fragmentStart);
        String suffix = fragmentStart < 0 ? "" : value.substring(fragmentStart);
        return value.substring(0, queryStart + 1) + mask(rawQuery) + suffix;
    }

    private static boolean isSensitiveName(String rawName) {
        if (rawName == null || rawName.isEmpty()) {
            return false;
        }
        try {
            String decoded = URLDecoder.decode(rawName, StandardCharsets.UTF_8);
            return SENSITIVE_PARAMETER.matcher(decoded).find();
        } catch (IllegalArgumentException exception) {
            // Treat malformed names conservatively; do not expose undecodable values.
            return true;
        }
    }
}
