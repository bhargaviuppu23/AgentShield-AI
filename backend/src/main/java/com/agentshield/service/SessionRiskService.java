package com.agentshield.service;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;
import com.agentshield.model.SessionSecurityEvent;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.model.UserSession.SessionRiskFactor;
import com.agentshield.repository.SessionSecurityEventRepository;
import com.agentshield.repository.UserSessionRepository;
import com.agentshield.security.RequestMetadataResolver.ClientContext;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/**
 * Deterministic risk-based login evaluation engine.
 * - Server-derived signals only (never trusts frontend risk scores).
 * - Never treats an IP or location change alone as proof of an attacker.
 * - Never permanently locks out legitimate users based on a single unusual signal.
 */
@Service
public class SessionRiskService {

    public record LoginRiskAssessment(
            int score,
            RiskLevel level,
            SessionStatus initialStatus,
            boolean requiresStepUp,
            boolean knownDevice,
            List<SessionRiskFactor> factors
    ) {}

    private final UserSessionRepository sessionRepo;
    private final SessionSecurityEventRepository eventRepo;

    public SessionRiskService(UserSessionRepository sessionRepo, SessionSecurityEventRepository eventRepo) {
        this.sessionRepo = sessionRepo;
        this.eventRepo = eventRepo;
    }

    public LoginRiskAssessment evaluateLogin(User user, ClientContext ctx, Instant now) {
        List<SessionRiskFactor> factors = new ArrayList<>();
        int score = 0;

        boolean hasPriorBaseline = user.getLastLoginAt() != null
                || (user.getKnownDeviceHashes() != null && !user.getKnownDeviceHashes().isEmpty());
        boolean knownDevice = user.getKnownDeviceHashes() != null
                && user.getKnownDeviceHashes().contains(ctx.deviceIdHash());

        // 1. New / unrecognized device (only penalized once user has an established login history)
        if (hasPriorBaseline && !knownDevice) {
            score += 30;
            factors.add(new SessionRiskFactor(
                    "New Unrecognized Device",
                    30,
                    "Device '" + ctx.deviceLabel() + "' is not in this account's known trusted devices."
            ));
        }

        // 2. Unusual IP change vs last login (ALONE = 15 pts = LOW — never treated as attacker alone)
        if (user.getLastLoginIp() != null && !user.getLastLoginIp().isBlank()
                && !"unknown".equalsIgnoreCase(user.getLastLoginIp())
                && !"unknown".equalsIgnoreCase(ctx.ipAddress())
                && !user.getLastLoginIp().equalsIgnoreCase(ctx.ipAddress())) {
            score += 15;
            factors.add(new SessionRiskFactor(
                    "IP Address Change",
                    15,
                    "Login IP changed from previous session (treated as weak advisory signal, not proof of compromise)."
            ));
        }

        // 3. Unusual coarse location hint (only when proxy headers are explicitly trusted and non-unknown)
        if (ctx.proxyHeadersTrusted()
                && user.getLastLoginLocation() != null && !user.getLastLoginLocation().isBlank()
                && !"unknown".equalsIgnoreCase(user.getLastLoginLocation())
                && !"unknown".equalsIgnoreCase(ctx.locationHint())
                && !user.getLastLoginLocation().equalsIgnoreCase(ctx.locationHint())) {
            score += 20;
            factors.add(new SessionRiskFactor(
                    "Location Change",
                    20,
                    "Coarse region changed from '" + user.getLastLoginLocation() + "' to '" + ctx.locationHint() + "'."
            ));
        }

        // 4. Recent failed login attempts (15-min window)
        Instant fifteenMinAgo = now.minus(15, ChronoUnit.MINUTES);
        List<SessionSecurityEvent> recentFailed = eventRepo.findByUserEmailIgnoreCaseAndEventTypeAndTimestampAfter(
                user.getEmail(), "LOGIN_FAILED", fifteenMinAgo
        );
        if (recentFailed.size() >= 5) {
            score += 35;
            factors.add(new SessionRiskFactor(
                    "Brute-Force / Repeated Failed Logins",
                    35,
                    recentFailed.size() + " failed login attempts on this account in the last 15 minutes."
            ));
        } else if (recentFailed.size() >= 3) {
            score += 25;
            factors.add(new SessionRiskFactor(
                    "Elevated Failed Logins",
                    25,
                    recentFailed.size() + " failed login attempts in the last 15 minutes."
            ));
        }

        // 5. Concurrent active sessions / login frequency anomaly
        List<UserSession> activeSessions = sessionRepo.findByUserIdAndStatusIn(
                user.getId(), List.of(SessionStatus.ACTIVE, SessionStatus.STEP_UP_REQUIRED)
        );
        long nonExpiredActive = activeSessions.stream()
                .filter(s -> s.getExpiresAt() == null || now.isBefore(s.getExpiresAt()))
                .count();
        if (nonExpiredActive >= 4) {
            score += 20;
            factors.add(new SessionRiskFactor(
                    "High Concurrent Sessions",
                    20,
                    nonExpiredActive + " active sessions currently open for this account."
            ));
        }

        Instant tenMinAgo = now.minus(10, ChronoUnit.MINUTES);
        long recentLogins = sessionRepo.findByUserIdAndCreatedAtAfterOrderByCreatedAtDesc(user.getId(), tenMinAgo).size();
        if (recentLogins >= 5) {
            score += 20;
            factors.add(new SessionRiskFactor(
                    "Unusual Login Frequency",
                    20,
                    recentLogins + " logins recorded within the last 10 minutes."
            ));
        }

        int bounded = Math.min(100, score);
        RiskLevel level = RiskLevel.fromScore(bounded);

        // Policy: LOW (0-29) => ACTIVE; MEDIUM+ (30-100) => STEP_UP_REQUIRED (never permanent account lockout)
        boolean stepUp = bounded >= 30;
        SessionStatus status = stepUp ? SessionStatus.STEP_UP_REQUIRED : SessionStatus.ACTIVE;

        if (factors.isEmpty()) {
            factors.add(new SessionRiskFactor(
                    "Normal Baseline",
                    0,
                    "Login matches expected device and activity baseline."
            ));
        }

        return new LoginRiskAssessment(bounded, level, status, stepUp, knownDevice, factors);
    }
}
