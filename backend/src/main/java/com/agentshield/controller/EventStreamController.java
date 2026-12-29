package com.agentshield.controller;

import com.agentshield.security.SecurityUtils;
import com.agentshield.service.SecurityEventBroadcaster;
import com.agentshield.service.SseTicketService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.Map;

@RestController
@RequestMapping("/api/events")
@Tag(name = "Real-Time Event Stream", description = "Ticket-authenticated SSE feed with role-scoped event filtering (no JWTs in URLs)")
public class EventStreamController {

    private final SecurityEventBroadcaster broadcaster;
    private final SseTicketService ticketService;

    public EventStreamController(SecurityEventBroadcaster broadcaster, SseTicketService ticketService) {
        this.broadcaster = broadcaster;
        this.ticketService = ticketService;
    }

    @PostMapping("/ticket")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "Issue a short-lived (30s) single-use opaque ticket for SSE subscription")
    public ResponseEntity<Map<String, Object>> issueTicket(Authentication auth) {
        String role = SecurityUtils.primaryRole(auth);
        String ticket = ticketService.issueTicket(auth.getName(), role);
        return ResponseEntity.ok(Map.of(
                "ticket", ticket,
                "expiresInSeconds", ticketService.getTtlSeconds(),
                "singleUse", true
        ));
    }

    @GetMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    @Operation(summary = "Subscribe to authorized SSE security events using a single-use opaque ticket")
    public SseEmitter stream(
            @RequestParam(name = "ticket", required = false) String ticket,
            HttpServletResponse response
    ) throws IOException {
        SseTicketService.TicketInfo info = ticketService.consumeTicket(ticket);
        if (info == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Invalid, expired, or reused SSE ticket\"}");
            return null;
        }
        return broadcaster.subscribe(info.userEmail(), info.role());
    }
}
