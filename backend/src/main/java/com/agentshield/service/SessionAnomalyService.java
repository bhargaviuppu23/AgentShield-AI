package com.agentshield.service;

import com.agentshield.enums.RiskLevel;
import com.agentshield.model.SessionSecurityEvent;
import com.agentshield.model.UploadedDocument;
import com.agentshield.repository.SessionSecurityEventRepository;
import com.agentshield.security.SessionContext;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

/**
 * User/session-scoped behavioural anomaly detection.
 * Complements agent-level BehaviourMonitoringService by detecting compromised-session
 * patterns such as confidential document exfiltration bursts and repeated blocked tool probes.
 */
@Service
public class SessionAnomalyService {

    private final SessionSecurityEventRepository eventRepo;
    private final SessionSecurityEventService eventService;
    private final SessionManagementService sessionService;

    public SessionAnomalyService(
            SessionSecurityEventRepository eventRepo,
            SessionSecurityEventService eventService,
            SessionManagementService sessionService
    ) {
        this.eventRepo = eventRepo;
        this.eventService = eventService;
        this.sessionService = sessionService;
    }

    /**
     * Records a document read and escalates the session if an unusual burst of
     * CONFIDENTIAL/RESTRICTED document accesses occurs within 10 minutes.
     */
    public boolean recordDocumentAccessAndCheckBurst(SessionContext ctx, UploadedDocument doc) {
        if (ctx == null || ctx.sessionId() == null) return false;
        String sensitivity = doc.getSensitivityLevel() != null ? doc.getSensitivityLevel().toUpperCase() : "INTERNAL";
        boolean sensitive = "CONFIDENTIAL".equals(sensitivity) || "RESTRICTED".equals(sensitivity) || doc.isFlaggedUnsafe();

        eventService.record(
                ctx.userId(), ctx.userEmail(), ctx.sessionId(),
                sensitive ? "SENSITIVE_DOC_ACCESS" : "DOC_ACCESS",
                sensitive ? RiskLevel.MEDIUM : RiskLevel.LOW,
                ctx.riskScore(), null, null, null,
                "Accessed document '" + doc.getTitle() + "' (sensitivity: " + sensitivity + ").",
                ctx.userEmail(),
                Map.of("documentId", doc.getId() != null ? doc.getId() : "", "sensitivity", sensitivity),
                false
        );

        if (!sensitive) return false;

        Instant tenMinAgo = Instant.now().minus(10, ChronoUnit.MINUTES);
        List<SessionSecurityEvent> recent = eventRepo.findBySessionIdAndEventTypeAndTimestampAfter(
                ctx.sessionId(), "SENSITIVE_DOC_ACCESS", tenMinAgo
        );
        if (recent.size() >= 3) {
            sessionService.escalateSessionRisk(
                    ctx.sessionId(),
                    35,
                    "Unusual burst of " + recent.size() + " confidential/restricted document reads in 10 minutes within this session.",
                    "UNUSUAL_DOC_ACCESS"
            );
            return true;
        }
        return false;
    }

    /**
     * Tracks blocked/unauthorized tool execution attempts per user session and escalates
     * risk when a session exhibits repeated suspicious tool probing.
     */
    public boolean recordToolOutcomeAndCheckPattern(SessionContext ctx, String toolId, boolean blocked, int toolRiskScore) {
        if (ctx == null || ctx.sessionId() == null || !blocked) return false;

        eventService.record(
                ctx.userId(), ctx.userEmail(), ctx.sessionId(),
                "SESSION_TOOL_BLOCKED",
                toolRiskScore >= 80 ? RiskLevel.HIGH : RiskLevel.MEDIUM,
                Math.max(ctx.riskScore(), toolRiskScore),
                null, null, null,
                "Blocked tool invocation '" + toolId + "' (risk " + toolRiskScore + ") in session.",
                ctx.userEmail(),
                Map.of("toolId", toolId, "toolRiskScore", toolRiskScore),
                false
        );

        Instant tenMinAgo = Instant.now().minus(10, ChronoUnit.MINUTES);
        List<SessionSecurityEvent> recent = eventRepo.findBySessionIdAndEventTypeAndTimestampAfter(
                ctx.sessionId(), "SESSION_TOOL_BLOCKED", tenMinAgo
        );
        if (recent.size() >= 3) {
            sessionService.escalateSessionRisk(
                    ctx.sessionId(),
                    35,
                    "Unusual tool execution pattern: " + recent.size() + " blocked tool calls within 10 minutes in this session.",
                    "UNUSUAL_TOOL_PATTERN"
            );
            return true;
        }
        return false;
    }
}
