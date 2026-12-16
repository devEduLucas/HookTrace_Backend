package com.hooktrace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicInteger;

import com.hooktrace.common.security.OutboundUrlPolicy;
import com.hooktrace.replay.ValidatedDnsResolver;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class OutboundUrlPolicyDnsPinningTests {

    @Test
    void shouldResolveOnceAndCarryTheApprovedAddressesToTheTransport() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        InetAddress approved = InetAddress.getByName("8.8.8.8");
        OutboundUrlPolicy policy = new OutboundUrlPolicy(false, false, host -> {
            lookups.incrementAndGet();
            assertEquals("replay.example", host);
            return new InetAddress[]{approved};
        });

        OutboundUrlPolicy.ValidatedDestination destination =
                policy.validateDestination("https://replay.example/webhook");
        ValidatedDnsResolver transportResolver =
                new ValidatedDnsResolver(destination.host(), destination.addresses());

        assertEquals(1, lookups.get());
        assertEquals(approved, transportResolver.resolve("replay.example")[0]);
        assertEquals(1, lookups.get(), "The HTTP transport must not perform another system DNS lookup.");
        assertThrows(java.net.UnknownHostException.class,
                () -> transportResolver.resolve("attacker-controlled.example"));
    }

    @Test
    void shouldRejectAHostnameWhenAnyResolvedAddressIsNotPublic() throws Exception {
        InetAddress publicAddress = InetAddress.getByName("8.8.8.8");
        InetAddress privateAddress = InetAddress.getByName("127.0.0.1");
        OutboundUrlPolicy policy = new OutboundUrlPolicy(
                false,
                false,
                host -> new InetAddress[]{publicAddress, privateAddress}
        );

        assertThrows(ResponseStatusException.class,
                () -> policy.validateDestination("https://mixed-answer.example/webhook"));
    }
}
