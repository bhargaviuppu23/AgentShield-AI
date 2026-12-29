package com.agentshield.controller;

import com.agentshield.model.SessionSecurityEvent;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.security.SecurityUtils;
import com.agentshield.security.SessionSecurityGuard;
import com.agentshield.service.AuthService;
import com.agentshield.service.SessionManagementService;
import com.agentshield.service.SessionSecurityEventService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@Tag(name = "Session Security", description = "Active session visibility, revocation, compromised-account containment, and login/session event logs")
public class SessionController {

    private final SessionManagementService sessionService;
    private final SessionSecurityEventService eventService;
    private final SessionSecurityGuard sessionGuard;
    private final AuthService authService;

    public SessionController(
            SessionManagementService sessionService,
            SessionSecurityEventService eventService,
            SessionSecurityGuard sessionGuard,
            AuthService authService
    ) {
        this.sessionService = sessionService;
        this.eventService = eventService;
        this.sessionGuard = sessionGuard;
        this.authService = authService;
    }

    @GetMapping("/sessions/me")
    @Operation(summary = "List caller's own active and recent sessions (never returns tokens or hashes)")
    public ResponseEntity<List<Map<String, Object>>> mySessions(Authentication auth) {
        User user = authService.getByEmail(auth.getName());
        return ResponseEntity.ok(sessionService.listUserSessions(user.getId()).stream().map(this::toSafeView).toList());
    }

    @DeleteMapping("/sessions/{sessionId}")
    @Operation(summary = "Revoke caller's own session (or any session for ADMIN with fresh auth)")
    public ResponseEntity<Map<String, Object>> revokeSession(
            @PathVariable String sessionId,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        User caller = authService.getByEmail(auth.getName());
        UserSession target = sessionService.getSessionForAuth(sessionId)
                .orElseThrow(() -> new com.agentshield.exception.ResourceNotFoundException("Session not found."));

        boolean isOwner = caller.getId().equals(target.getUserId());
        if (!isOwner && !SecurityUtils.isAdmin(auth)) {
            throw new AccessDeniedException("You can only revoke your own sessions.");
        }
        if (!isOwner) {
            sessionGuard.requireFreshAuth(httpReq, "revoke another user's session");
        }

        UserSession revoked = sessionService.revokeSession(sessionId, auth.getName(),
                isOwner ? "Revoked by session owner" : "Revoked by administrator");
        return ResponseEntity.ok(toSafeView(revoked));
    }

    @DeleteMapping("/sessions/me/all")
    @Operation(summary = "Terminate all active sessions for the current user")
    public ResponseEntity<Map<String, Object>> revokeAllMine(Authentication auth) {
        User user = authService.getByEmail(auth.getName());
        int count = sessionService.revokeAllUserSessions(user.getId(), auth.getName(), "User terminated all sessions");
        return ResponseEntity.ok(Map.of("revokedCount", count, "message", "Terminated " + count + " active session(s)."));
    }

    @GetMapping("/admin/sessions")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "List all user sessions for compromised-account monitoring (ADMIN only)")
    public ResponseEntity<List<Map<String, Object>>> listAllSessions() {
        return ResponseEntity.ok(sessionService.listAllSessions().stream().map(this::toSafeView).toList());
    }

    @PostMapping("/admin/users/{userId}/revoke-sessions")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Immediately terminate every active session for a compromised account (ADMIN + fresh auth)")
    public ResponseEntity<Map<String, Object>> terminateUserSessions(
            @PathVariable String userId,
            @RequestBody(required = false) Map<String, String> body,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        sessionGuard.requireFreshAuth(httpReq, "terminate all sessions for user");
        String reason = body != null && body.get("reason") != null ? body.get("reason") : "Compromised account containment";
        int count = sessionService.revokeAllUserSessions(userId, auth.getName(), reason);
        return ResponseEntity.ok(Map.of("userId", userId, "revokedCount", count));
    }

    @GetMapping("/admin/session-events")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "List recent login and session security events (secrets strictly excluded)")
    public ResponseEntity<List<SessionSecurityEvent>> listSessionEvents() {
        return ResponseEntity.ok(eventService.listRecent());
    }

    private Map<String, Object> toSafeView(UserSession s) {
        return Map.ofEntries(
                Map.entry("id", s.getId() != null ? s.getId() : ""),
                Map.entry("userId", s.getUserId() != null ? s.getUserId() : ""),
                Map.entry("userEmail", s.getUserEmail() != null ? s.getUserEmail() : ""),
                Map.entry("role", s.getRole() != null ? s.getRole() : ""),
                Map.entry("status", s.getStatus() != null ? s.getStatus().name() : "UNKNOWN"),
                Map.entry("deviceLabel", s.getDeviceLabel() != null ? s.getDeviceLabel() : "Unknown"),
                Map.entry("ipAddress", s.getIpAddress() != null ? s.getIpAddress() : "unknown"),
                Map.entry("locationHint", s.getLocationHint() != null ? s.getLocationHint() : "unknown"),
                Map.entry("trustedDevice", s.isTrustedDevice()),
                Map.entry("riskScore", s.getRiskScore()),
                Map.entry("riskLevel", s.getRiskLevel() != null ? s.getRiskLevel().name() : "LOW"),
                Map.entry("riskFactors", s.getRiskFactors() != null ? s.getRiskFactors() : List.of()),
                Map.entry("requiresStepUp", s.isRequiresStepUp()),
                Map.entry("mfaVerified", s.isMfaVerified()),
                Map.entry("createdAt", s.getCreatedAt() != null ? s.getCreatedAt().toString() : ""),
                Map.entry("lastActivityAt", s.getLastActivityAt() != null ? s.getLastActivityAt().toString() : ""),
                Map.entry("expiresAt", s.getExpiresAt() != null ? s.getExpiresAt().toString() : ""),
                Map.entry("revokedAt", s.getRevokedAt() != null ? s.getRevokedAt().toString() : ""),
                Map.entry("revokedBy", s.getRevokedBy() != null ? s.getRevokedBy() : ""),
                Map.entry("revocationReason", s.getRevocationReason() != null ? s.getRevocationReason() : "")
        );
    }
}
