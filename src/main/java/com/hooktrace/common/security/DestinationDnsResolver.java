package com.hooktrace.common.security;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Resolves outbound destination hosts. Keeping DNS behind an interface allows
 * the exact validated answers to be carried into the HTTP transport.
 */
@FunctionalInterface
public interface DestinationDnsResolver {
    InetAddress[] resolve(String host) throws UnknownHostException;
}
