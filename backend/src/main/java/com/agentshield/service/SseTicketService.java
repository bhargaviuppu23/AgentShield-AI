package com.agentshield.service;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class SseTicketService {

    private static final long TICKET_TTL_SECONDS = 30L;

    public record TicketInfo(String userEmail, String role, Instant expiresAt) {}

    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, TicketInfo> tickets = new ConcurrentHashMap<>();

    public String issueTicket(String userEmail, String role) {
        purgeExpired();
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        tickets.put(ticket, new TicketInfo(userEmail, role, Instant.now().plusSeconds(TICKET_TTL_SECONDS)));
        return ticket;
    }

    /**
     * Atomically consumes a single-use opaque ticket.
     * Returns null if missing, already used, or expired.
     */
    public TicketInfo consumeTicket(String ticket) {
        if (ticket == null || ticket.isBlank()) return null;
        TicketInfo info = tickets.remove(ticket.trim());
        if (info == null) return null;
        if (Instant.now().isAfter(info.expiresAt())) return null;
        return info;
    }

    public long getTtlSeconds() {
        return TICKET_TTL_SECONDS;
    }

    private void purgeExpired() {
        Instant now = Instant.now();
        for (Map.Entry<String, TicketInfo> entry : tickets.entrySet()) {
            if (now.isAfter(entry.getValue().expiresAt())) {
                tickets.remove(entry.getKey());
            }
        }
    }
}
