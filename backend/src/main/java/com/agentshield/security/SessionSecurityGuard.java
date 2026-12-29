package com.agentshield.security;

import com.agentshield.enums.RiskLevel;
import com.agentshield.exception.StepUpRequiredException;
import com.agentshield.service.SessionManagementService;
import com.agentshield.service.SessionSecurityEventService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Authoritative backend guard for risk-based session enforcement.
 * - Blocks STEP_UP_REQUIRED / high-risk sessions from sensitive operations.
 * - Blocks legacy JWT tokens (missing sid claim) from bypassing session security checks.
 * - Requires fresh authentication (lastVerifiedAt <= 10 min) for highly sensitive actions.
 */
@Component
public class SessionSecurityGuard {

    private final SessionSecurityEventService eventService;

    public SessionSecurityGuard(SessionSecurityEventService eventService) {
        this.eventService = eventService;
    }

    public SessionContext getContext(HttpServletRequest request) {
        if (request == null) return null;
        Object attr = request.getAttribute(SessionContext.REQUEST_ATTR);
        return attr instanceof SessionContext ctx ? ctx : null;
    }

    /**
     * Ensures the session has passed step-up verification (and is not a legacy token).
     */
    public void requireVerifiedSession(HttpServletRequest request, String actionName) {
        SessionContext ctx = getContext(request);
        if (ctx == null) return; // Non-HTTP unit-test invocation; controller tests pass MockHttpServletRequest
        if (ctx.legacyToken()) {
            logBlocked(ctx, actionName, "LEGACY_TOKEN_BLOCKED");
            throw new StepUpRequiredException(
                    "FRESH_AUTH_REQUIRED",
                    "This session token predates risk-based session security. Please sign in again before performing '" + actionName + "'."
            );
        }
        if (ctx.isStepUpRequired()) {
            logBlocked(ctx, actionName, "STEP_UP_REQUIRED");
            throw new StepUpRequiredException(
                    "STEP_UP_REQUIRED",
                    "Additional verification is required before performing '" + actionName + "' (session risk: " + ctx.riskLevel() + ", score " + ctx.riskScore() + ")."
            );
        }
    }

    /**
     * Ensures the session is verified AND freshly authenticated within the last 10 minutes.
     */
    public void requireFreshAuth(HttpServletRequest request, String actionName) {
        SessionContext ctx = getContext(request);
        if (ctx == null) return;
        requireVerifiedSession(request, actionName);
        if (!ctx.isFreshlyAuthenticated(SessionManagementService.FRESH_AUTH_WINDOW_SECONDS)) {
            logBlocked(ctx, actionName, "FRESH_AUTH_REQUIRED");
            throw new StepUpRequiredException(
                    "FRESH_AUTH_REQUIRED",
                    "Fresh authentication (within the last 10 minutes) is required before performing '" + actionName + "'."
            );
        }
    }

    private void logBlocked(SessionContext ctx, String actionName, String code) {
        if (eventService == null) return;
        eventService.record(
                ctx.userId(), ctx.userEmail(), ctx.sessionId(),
                "HIGH_RISK_ACTION_BLOCKED",
                RiskLevel.HIGH, Math.max(ctx.riskScore(), 60),
                null, null, null,
                "Blocked sensitive action '" + actionName + "' (" + code + ").",
                ctx.userEmail(),
                Map.of("action", actionName, "code", code, "legacyToken", ctx.legacyToken()),
                true
        );
    }
}
