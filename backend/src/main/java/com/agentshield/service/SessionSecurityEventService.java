package com.agentshield.service;

import com.agentshield.enums.RiskLevel;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.SessionSecurityEvent;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.SessionSecurityEventRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Persists privacy-safe session/account security events, alerts administrators on suspicious activity,
 * and appends tamper-evident audit chain entries.
 * NEVER logs passwords, OTPs, TOTP secrets, raw JWTs, or API keys.
 */
@Service
public class SessionSecurityEventService {

    private final SessionSecurityEventRepository eventRepo;
    private final SecurityAlertRepository alertRepo;
    private final AuditLogService auditLogService;
    private final InvestigationService investigationService;
    private final SecurityEventBroadcaster broadcaster;

    @Autowired
    public SessionSecurityEventService(
            SessionSecurityEventRepository eventRepo,
            SecurityAlertRepository alertRepo,
            AuditLogService auditLogService,
            InvestigationService investigationService,
            SecurityEventBroadcaster broadcaster
    ) {
        this.eventRepo = eventRepo;
        this.alertRepo = alertRepo;
        this.auditLogService = auditLogService;
        this.investigationService = investigationService;
        this.broadcaster = broadcaster;
    }

    public SessionSecurityEvent record(
            String userId,
            String userEmail,
            String sessionId,
            String eventType,
            RiskLevel severity,
            int riskScore,
            String ipAddress,
            String deviceLabel,
            String locationHint,
            String summary,
            String actor,
            Map<String, Object> metadata,
            boolean alertAdmins
    ) {
        SessionSecurityEvent ev = new SessionSecurityEvent();
        ev.setUserId(userId);
        ev.setUserEmail(userEmail);
        ev.setSessionId(sessionId);
        ev.setEventType(eventType);
        ev.setSeverity(severity != null ? severity : RiskLevel.LOW);
        ev.setRiskScore(riskScore);
        ev.setIpAddress(ipAddress);
        ev.setDeviceLabel(deviceLabel);
        ev.setLocationHint(locationHint);
        ev.setSummary(redactSensitive(summary));
        ev.setActor(actor != null ? actor : userEmail);
        ev.setMetadata(sanitizeMetadata(metadata));
        ev.setTimestamp(Instant.now());

        SessionSecurityEvent saved = eventRepo.save(ev);

        if (auditLogService != null) {
            auditLogService.append(
                    ev.getActor(), "session-security", sessionId, saved.getId(),
                    eventType, riskScore,
                    severity == RiskLevel.CRITICAL || severity == RiskLevel.HIGH ? "ALERT" : "LOGGED",
                    ev.getSummary(), "auth_session_guard", eventType
            );
        }

        if (investigationService != null && (alertAdmins || severity == RiskLevel.HIGH || severity == RiskLevel.CRITICAL)) {
            investigationService.record(
                    sessionId != null ? sessionId : "acct-" + (userId != null ? userId : "unknown"),
                    sessionId, null, null,
                    "session-security", "Account & Session Guard",
                    eventType, 1,
                    eventType.replace('_', ' ') + " — " + (userEmail != null ? userEmail : "unknown"),
                    ev.getSummary(),
                    ev.getSeverity(), null, "COMPROMISED_ACCOUNT",
                    ev.getMetadata()
            );
        }

        if (alertAdmins && alertRepo != null) {
            SecurityAlert alert = new SecurityAlert();
            alert.setAlertType("Session Security: " + eventType.replace('_', ' '));
            alert.setTitle(eventType.replace('_', ' ') + " — " + (userEmail != null ? userEmail : "Account"));
            alert.setDescription(ev.getSummary());
            alert.setSeverity(ev.getSeverity());
            alert.setAgentName("Session Security Guard");
            alert.setInteractionId(sessionId != null ? sessionId : saved.getId());
            SecurityAlert savedAlert = alertRepo.save(alert);

            if (broadcaster != null) {
                broadcaster.broadcast("security_alert", Map.of(
                        "id", savedAlert.getId(),
                        "title", savedAlert.getTitle(),
                        "severity", savedAlert.getSeverity().name(),
                        "agentName", savedAlert.getAgentName(),
                        "timestamp", savedAlert.getCreatedAt().toString()
                ));
            }
        }

        return saved;
    }

    public List<SessionSecurityEvent> listRecent() {
        return eventRepo.findTop100ByOrderByTimestampDesc();
    }

    public List<SessionSecurityEvent> listByUser(String userId) {
        return eventRepo.findByUserIdOrderByTimestampDesc(userId);
    }

    public List<SessionSecurityEvent> listBySession(String sessionId) {
        return eventRepo.findBySessionIdOrderByTimestampDesc(sessionId);
    }

    private Map<String, Object> sanitizeMetadata(Map<String, Object> raw) {
        Map<String, Object> clean = new HashMap<>();
        if (raw == null) return clean;
        raw.forEach((k, v) -> {
            if (k == null) return;
            String lk = k.toLowerCase();
            if (lk.contains("password") || lk.contains("secret") || lk.contains("token")
                    || lk.contains("jwt") || lk.contains("otp") || lk.contains("apikey")
                    || lk.contains("api_key") || lk.contains("authorization")) {
                return;
            }
            clean.put(k, v instanceof String s ? redactSensitive(s) : v);
        });
        return clean;
    }

    private String redactSensitive(String raw) {
        if (raw == null) return "";
        return raw.replaceAll("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+", "[REDACTED_JWT]")
                .replaceAll("AIza[0-9A-Za-z_-]{20,}", "[REDACTED_KEY]")
                .replaceAll("AQ\\.[0-9A-Za-z_.-]{20,}", "[REDACTED_KEY]");
    }
}
