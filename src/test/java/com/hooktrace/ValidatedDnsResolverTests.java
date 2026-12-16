package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;

import com.hooktrace.replay.ValidatedDnsResolver;
import org.junit.jupiter.api.Test;

class ValidatedDnsResolverTests {

    @Test
    void shouldReturnOnlyTheAddressesApprovedDuringDestinationValidation() throws Exception {
        InetAddress approved = InetAddress.getByName("8.8.8.8");
        InetAddress[] validated = {approved};
        ValidatedDnsResolver resolver = new ValidatedDnsResolver("Replay.Example", List.of(validated));

        assertArrayEquals(validated, resolver.resolve("replay.example"));
        assertEquals("replay.example", resolver.resolveCanonicalHostname("REPLAY.EXAMPLE"));
    }

    @Test
    void shouldNeverResolveAnUnvalidatedHostname() throws Exception {
        InetAddress approved = InetAddress.getByName("8.8.8.8");
        ValidatedDnsResolver resolver = new ValidatedDnsResolver("replay.example", List.of(approved));

        assertThrows(UnknownHostException.class, () -> resolver.resolve("internal.example"));
        assertThrows(UnknownHostException.class, () -> resolver.resolveCanonicalHostname("internal.example"));
    }
}
