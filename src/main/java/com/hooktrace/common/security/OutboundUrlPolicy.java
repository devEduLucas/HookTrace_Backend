package com.hooktrace.common.security;

import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Validates user-controlled outbound destinations before a network connection.
 * Replay must use the validated IP answers through ValidatedDnsResolver; doing
 * another operating-system DNS lookup would reopen the DNS-rebinding window.
 *
 * Production networks must additionally enforce outbound egress rules.
 */
@Component
public class OutboundUrlPolicy {

    private final boolean allowHttp;
    private final boolean allowPrivateAddresses;
    private final DestinationDnsResolver dnsResolver;

    @Autowired
    public OutboundUrlPolicy(
            @Value("${app.replay.allow-http:false}") boolean allowHttp,
            @Value("${app.replay.allow-private-addresses:false}") boolean allowPrivateAddresses,
            DestinationDnsResolver dnsResolver
    ) {
        this.allowHttp = allowHttp;
        this.allowPrivateAddresses = allowPrivateAddresses;
        this.dnsResolver = dnsResolver;
    }

    /**
     * Kept for focused policy tests and non-network call sites.
     */
    public OutboundUrlPolicy(boolean allowHttp, boolean allowPrivateAddresses) {
        this(allowHttp, allowPrivateAddresses, InetAddress::getAllByName);
    }

    public URI validate(String value) {
        return validateDestination(value).uri();
    }

    /**
     * Returns the URI and the exact DNS answers that passed the policy.
     * Callers opening a connection must pass these addresses to the transport.
     */
    public ValidatedDestination validateDestination(String value) {
        if (value == null || value.isBlank() || value.length() > 2048) {
            throw invalidDestination();
        }

        final URI uri;
        try {
            uri = new URI(value.trim());
        } catch (URISyntaxException exception) {
            throw invalidDestination();
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme) && !"http".equals(scheme)) {
            throw invalidDestination();
        }
        if ("http".equals(scheme) && !allowHttp) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Destinos HTTP não são permitidos. Configure uma URL HTTPS."
            );
        }
        if (!uri.isAbsolute() || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null || uri.getPort() > 65535 || uri.getPort() == 0) {
            throw invalidDestination();
        }

        String host = stripIpv6Brackets(uri.getHost()).toLowerCase(Locale.ROOT);
        if (host.isBlank() || host.endsWith(".") || isLocalHostname(host)) {
            throw invalidDestination();
        }

        try {
            if (!host.contains(":")) {
                host = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            }

            InetAddress[] addresses = dnsResolver.resolve(host);
            if (addresses == null || addresses.length == 0) {
                throw invalidDestination();
            }
            if (!allowPrivateAddresses) {
                for (InetAddress address : addresses) {
                    if (address == null || !isPublicAddress(address)) {
                        throw invalidDestination();
                    }
                }
            } else if (List.of(addresses).contains(null)) {
                throw invalidDestination();
            }

            return new ValidatedDestination(uri.normalize(), host, List.of(addresses.clone()));
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw invalidDestination();
        }
    }

    private static boolean isLocalHostname(String host) {
        return host.equals("localhost")
                || host.endsWith(".localhost")
                || host.endsWith(".local")
                || host.endsWith(".internal")
                || host.endsWith(".lan")
                || host.equals("ip6-localhost");
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]")) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static boolean isPublicAddress(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress()
                || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return false;
        }

        byte[] bytes = address.getAddress();
        if (address instanceof Inet4Address) {
            int first = bytes[0] & 0xff;
            int second = bytes[1] & 0xff;
            int third = bytes[2] & 0xff;

            if (first == 0 || first == 10 || first == 127 || first >= 224) return false;
            if (first == 100 && second >= 64 && second <= 127) return false;
            if (first == 169 && second == 254) return false;
            if (first == 172 && second >= 16 && second <= 31) return false;
            if (first == 192 && (second == 0 || second == 168)) return false;
            if (first == 192 && second == 88 && third == 99) return false;
            if (first == 198 && (second == 18 || second == 19 || second == 51)) return false;
            if (first == 203 && second == 0 && third == 113) return false;
            return true;
        }

        if (address instanceof Inet6Address) {
            int first = bytes[0] & 0xff;
            int second = bytes[1] & 0xff;
            boolean ipv4Mapped = true;
            for (int index = 0; index < 10; index++) {
                if (bytes[index] != 0) {
                    ipv4Mapped = false;
                    break;
                }
            }
            ipv4Mapped = ipv4Mapped && (bytes[10] & 0xff) == 0xff && (bytes[11] & 0xff) == 0xff;

            boolean globalUnicast = (first & 0xe0) == 0x20;
            boolean specialPurpose2001 = first == 0x20 && second == 0x01
                    && ((bytes[2] & 0xfe) == 0);
            boolean sixToFour = first == 0x20 && second == 0x02;
            boolean documentation = first == 0x20 && second == 0x01
                    && (bytes[2] & 0xff) == 0x0d && (bytes[3] & 0xff) == 0xb8;
            boolean nat64 = first == 0x00 && second == 0x64
                    && (bytes[2] & 0xff) == 0xff && (bytes[3] & 0xff) == 0x9b;

            return globalUnicast
                    && !specialPurpose2001
                    && !sixToFour
                    && !documentation
                    && !nat64
                    && !ipv4Mapped;
        }

        return false;
    }

    private static ResponseStatusException invalidDestination() {
        return new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "URL de destino inválida ou não permitida."
        );
    }

    public record ValidatedDestination(URI uri, String host, List<InetAddress> addresses) {
        public ValidatedDestination {
            addresses = List.copyOf(addresses);
            if (addresses.isEmpty()) {
                throw new IllegalArgumentException("O destino validado precisa possuir ao menos um IP.");
            }
        }

        public ValidatedDestination withUri(URI newUri) {
            return new ValidatedDestination(newUri, host, addresses);
        }
    }
}
