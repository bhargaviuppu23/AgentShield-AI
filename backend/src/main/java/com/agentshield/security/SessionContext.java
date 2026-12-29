package com.agentshield.security;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;

import java.time.Instant;

/**
 * Request-scoped server-verified session security context attached by JwtAuthenticationFilter.
 * Never populated from frontend headers or request bodies.
 */
public record SessionContext(
        String sessionId,
        String userId,
        String userEmail,
        String role,
        SessionStatus status,
        int riskScore,
        RiskLevel riskLevel,
        boolean mfaVerified,
        boolean legacyToken,
        Instant lastVerifiedAt,
        Instant stepUpExpiresAt
) {
    public static final String REQUEST_ATTR = "AGENTSHIELD_SESSION_CONTEXT";

    public boolean isFreshlyAuthenticated(long maxAgeSeconds) {
        if (legacyToken || lastVerifiedAt == null) return false;
        return Instant.now().isBefore(lastVerifiedAt.plusSeconds(maxAgeSeconds));
    }

    public boolean isStepUpRequired() {
        if (legacyToken) return true;
        if (status == SessionStatus.STEP_UP_REQUIRED) return true;
        if (stepUpExpiresAt != null && Instant.now().isAfter(stepUpExpiresAt) && riskLevel != RiskLevel.LOW) {
            return true;
        }
        return false;
    }
}
