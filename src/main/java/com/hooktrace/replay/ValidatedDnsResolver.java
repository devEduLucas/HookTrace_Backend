package com.hooktrace.replay;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Objects;

import org.apache.hc.client5.http.DnsResolver;

/**
 * Supplies only the IP addresses approved by OutboundUrlPolicy.
 *
 * A resolver instance belongs to one replay request. It deliberately refuses
 * all other hostnames and never performs a second system DNS lookup.
 */
public final class ValidatedDnsResolver implements DnsResolver {
    private final String validatedHost;
    private final InetAddress[] validatedAddresses;

    public ValidatedDnsResolver(String validatedHost, List<InetAddress> validatedAddresses) {
        this.validatedHost = normalize(validatedHost);
        this.validatedAddresses = Objects.requireNonNull(validatedAddresses, "validatedAddresses")
                .toArray(InetAddress[]::new);
        if (this.validatedAddresses.length == 0) {
            throw new IllegalArgumentException("A validação DNS não retornou endereços.");
        }
    }

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        if (!validatedHost.equals(normalize(host))) {
            throw new UnknownHostException("Host não corresponde ao destino validado.");
        }
        return validatedAddresses.clone();
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
        if (!validatedHost.equals(normalize(host))) {
            throw new UnknownHostException("Host não corresponde ao destino validado.");
        }
        return validatedHost;
    }

    private static String normalize(String host) {
        String normalized = host == null ? "" : host.trim().toLowerCase(java.util.Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            return normalized.substring(1, normalized.length() - 1);
        }
        return normalized;
    }
}
