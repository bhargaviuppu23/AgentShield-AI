package com.agentshield.service;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ConflictException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.StepUpChallenge;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.repository.StepUpChallengeRepository;
import com.agentshield.repository.UserRepository;
import com.agentshield.repository.UserSessionRepository;
import com.agentshield.security.RequestMetadataResolver.ClientContext;
import com.agentshield.security.TotpService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.mongodb.core.FindAndModifyOptions;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages server-side user sessions, short-TTL validation cache with immediate revocation
 * invalidation, atomic challenge consumption, TOTP replay prevention, and fresh re-authentication.
 */
@Service
public class SessionManagementService {

    public static final long FRESH_AUTH_WINDOW_SECONDS = 600L; // 10 minutes
    public static final long STEP_UP_WINDOW_SECONDS = 600L;    // 10 minutes
    private static final long CHALLENGE_TTL_SECONDS = 300L;    // 5 minutes
    private static final long CACHE_TTL_MS = 15_000L;          // 15s read cache (invalidated immediately on write)
    private static final int MAX_CACHE_ENTRIES = 10_000;

    private record CachedSession(UserSession session, long cachedAtMs) {}

    private final UserSessionRepository sessionRepo;
    private final StepUpChallengeRepository challengeRepo;
    private final UserRepository userRepo;
    private final PasswordEncoder passwordEncoder;
    private final TotpService totpService;
    private final SessionSecurityEventService eventService;
    private final MongoTemplate mongoTemplate;
    private final long jwtExpirationMs;

    private final ConcurrentHashMap<String, CachedSession> sessionCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Object> fallbackLocks = new ConcurrentHashMap<>();

    @Autowired
    public SessionManagementService(
            UserSessionRepository sessionRepo,
            StepUpChallengeRepository challengeRepo,
            UserRepository userRepo,
            PasswordEncoder passwordEncoder,
            TotpService totpService,
            SessionSecurityEventService eventService,
            MongoTemplate mongoTemplate,
            @Value("${app.jwt.expiration-ms:86400000}") long jwtExpirationMs
    ) {
        this.sessionRepo = sessionRepo;
        this.challengeRepo = challengeRepo;
        this.userRepo = userRepo;
        this.passwordEncoder = passwordEncoder;
        this.totpService = totpService;
        this.eventService = eventService;
        this.mongoTemplate = mongoTemplate;
        this.jwtExpirationMs = jwtExpirationMs;
    }

    public UserSession createSession(User user, ClientContext ctx, SessionRiskService.LoginRiskAssessment risk) {
        Instant now = Instant.now();
        UserSession session = new UserSession();
        session.setUserId(user.getId());
        session.setUserEmail(user.getEmail());
        session.setRole(user.getRole().name());
        session.setStatus(risk.initialStatus());
        session.setDeviceIdHash(ctx.deviceIdHash());
        session.setDeviceLabel(ctx.deviceLabel());
        session.setIpAddress(ctx.ipAddress());
        session.setLocationHint(ctx.locationHint());
        session.setUserAgentSummary(ctx.userAgentSummary());
        session.setTrustedDevice(risk.knownDevice());
        session.setProxyHeadersTrusted(ctx.proxyHeadersTrusted());
        session.setRiskScore(risk.score());
        session.setRiskLevel(risk.level());
        session.setRiskFactors(risk.factors());
        session.setRequiresStepUp(risk.requiresStepUp());
        session.setMfaVerified(false);
        // Only grant fresh-auth timestamp immediately on clean LOW-risk login
        session.setLastVerifiedAt(risk.requiresStepUp() ? null : now);
        session.setCreatedAt(now);
        session.setLastActivityAt(now);
        session.setExpiresAt(now.plusMillis(jwtExpirationMs));

        UserSession saved = sessionRepo.save(session);
        cachePut(saved);
        return saved;
    }

    public StepUpChallenge issueChallenge(User user, UserSession session) {
        StepUpChallenge ch = new StepUpChallenge();
        ch.setUserId(user.getId());
        ch.setSessionId(session.getId());
        ch.setMethod(user.isMfaEnabled() ? "TOTP" : "PASSWORD_REAUTH");
        ch.setStatus("PENDING");
        ch.setAttempts(0);
        ch.setMaxAttempts(5);
        ch.setCreatedAt(Instant.now());
        ch.setExpiresAt(Instant.now().plusSeconds(CHALLENGE_TTL_SECONDS));
        return challengeRepo.save(ch);
    }

    /**
     * Looks up a session using a short TTL cache to avoid hitting MongoDB on every request.
     * Immediately invalidated on revoke/update/elevate on this node.
     */
    public Optional<UserSession> getSessionForAuth(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) return Optional.empty();
        long nowMs = System.currentTimeMillis();
        CachedSession cached = sessionCache.get(sessionId);
        if (cached != null && (nowMs - cached.cachedAtMs()) < CACHE_TTL_MS) {
            return Optional.of(cached.session());
        }
        Optional<UserSession> db = sessionRepo.findById(sessionId);
        db.ifPresent(this::cachePut);
        return db;
    }

    public boolean isSessionUsable(UserSession session) {
        if (session == null) return false;
        if (session.getStatus() == SessionStatus.REVOKED || session.getStatus() == SessionStatus.EXPIRED) {
            return false;
        }
        return session.getExpiresAt() == null || Instant.now().isBefore(session.getExpiresAt());
    }

    /**
     * Verifies a single-use step-up challenge using TOTP (when MFA enrolled) or fresh password re-auth.
     * Uses atomic transitions to prevent replay and concurrent verification races.
     * Does NOT permanently lock out legitimate accounts on failed attempts.
     */
    public UserSession verifyStepUpChallenge(String challengeId, String sessionId, String userId, String password, String totpCode) {
        StepUpChallenge ch = challengeRepo.findById(challengeId)
                .orElseThrow(() -> new ResourceNotFoundException("Verification challenge not found."));
        if (!userId.equals(ch.getUserId()) || !sessionId.equals(ch.getSessionId())) {
            throw new BadRequestException("Challenge does not match the current authenticated session.");
        }
        Instant now = Instant.now();
        if (ch.getExpiresAt() != null && now.isAfter(ch.getExpiresAt())) {
            ch.setStatus("EXPIRED");
            challengeRepo.save(ch);
            throw new BadRequestException("Verification challenge has expired. Request a new challenge.");
        }
        if (!"PENDING".equals(ch.getStatus())) {
            throw new ConflictException("Verification challenge has already been consumed or invalidated.");
        }

        User user = userRepo.findById(userId).orElseThrow(() -> new ResourceNotFoundException("User not found."));
        UserSession session = sessionRepo.findById(sessionId).orElseThrow(() -> new ResourceNotFoundException("Session not found."));
        if (!isSessionUsable(session)) {
            throw new BadRequestException("Session is no longer active.");
        }

        // Verify factor before consuming challenge
        boolean verified = false;
        boolean mfaUsed = false;
        String failReason = "Invalid verification credentials.";

        if ("TOTP".equals(ch.getMethod()) || user.isMfaEnabled()) {
            if (totpCode == null || totpCode.isBlank()) {
                failReason = "A 6-digit authenticator code is required.";
            } else {
                long step = totpService.verifyAndReturnStep(user.getTotpSecretEncrypted(), totpCode, user.getLastUsedTotpStep(), now);
                if (step > 0 && consumeTotpStepAtomically(user.getId(), step)) {
                    verified = true;
                    mfaUsed = true;
                } else {
                    failReason = "Invalid or already-used 6-digit authenticator code.";
                }
            }
        } else {
            if (password != null && !password.isBlank() && passwordEncoder.matches(password, user.getPassword())) {
                verified = true;
            } else {
                failReason = "Incorrect password for additional verification.";
            }
        }

        if (!verified) {
            int newAttempts = incrementChallengeAttemptsAtomically(ch.getId(), ch.getMaxAttempts());
            boolean invalidated = newAttempts >= ch.getMaxAttempts();
            eventService.record(
                    user.getId(), user.getEmail(), sessionId,
                    "STEP_UP_FAILED",
                    invalidated ? RiskLevel.HIGH : RiskLevel.MEDIUM,
                    session.getRiskScore(), session.getIpAddress(), session.getDeviceLabel(), session.getLocationHint(),
                    "Additional verification failed (attempt " + newAttempts + "/" + ch.getMaxAttempts() + ")"
                            + (invalidated ? "; challenge invalidated (account NOT permanently locked)." : "."),
                    user.getEmail(), Map.of("challengeId", ch.getId(), "attempts", newAttempts, "invalidated", invalidated),
                    invalidated
            );
            throw new BadRequestException(invalidated
                    ? "Too many failed verification attempts. Challenge invalidated — please sign in again to obtain a new challenge."
                    : failReason);
        }

        // Atomically consume challenge PENDING -> VERIFIED (prevents concurrent replay)
        StepUpChallenge consumed = consumeChallengeAtomically(ch.getId(), now);
        if (consumed == null) {
            throw new ConflictException("Verification challenge was already used by a concurrent request.");
        }

        // Promote session to ACTIVE + mark device trusted + refresh fresh-auth window
        session.setStatus(SessionStatus.ACTIVE);
        session.setRequiresStepUp(false);
        session.setMfaVerified(mfaUsed || session.isMfaVerified());
        session.setLastVerifiedAt(now);
        session.setStepUpExpiresAt(now.plusSeconds(STEP_UP_WINDOW_SECONDS));
        session.setTrustedDevice(true);
        session.setLastActivityAt(now);
        UserSession saved = sessionRepo.save(session);
        cachePut(saved);

        // Trust device hash on user baseline after successful verification
        if (session.getDeviceIdHash() != null && !session.getDeviceIdHash().isBlank()) {
            user.getKnownDeviceHashes().add(session.getDeviceIdHash());
            user.setLastLoginAt(now);
            user.setLastLoginIp(session.getIpAddress());
            user.setLastLoginLocation(session.getLocationHint());
            userRepo.save(user);
        }

        eventService.record(
                user.getId(), user.getEmail(), sessionId,
                "STEP_UP_PASSED", RiskLevel.LOW, session.getRiskScore(),
                session.getIpAddress(), session.getDeviceLabel(), session.getLocationHint(),
                "Additional verification passed (" + (mfaUsed ? "TOTP MFA" : "Password Re-Auth") + "); session elevated to ACTIVE.",
                user.getEmail(), Map.of("method", mfaUsed ? "TOTP" : "PASSWORD_REAUTH"), false
        );
        return saved;
    }

    /**
     * Fresh authentication check for highly sensitive operations on an existing session.
     * Verifies password AND (if MFA enabled) TOTP with replay prevention.
     */
    public UserSession performFreshAuth(String sessionId, String userId, String password, String totpCode) {
        User user = userRepo.findById(userId).orElseThrow(() -> new ResourceNotFoundException("User not found."));
        UserSession session = sessionRepo.findById(sessionId).orElseThrow(() -> new ResourceNotFoundException("Session not found."));
        if (!isSessionUsable(session)) {
            throw new BadRequestException("Session is revoked or expired.");
        }
        Instant now = Instant.now();

        boolean passOk = password != null && !password.isBlank() && passwordEncoder.matches(password, user.getPassword());
        boolean mfaOk = true;
        if (user.isMfaEnabled()) {
            long step = totpService.verifyAndReturnStep(user.getTotpSecretEncrypted(), totpCode, user.getLastUsedTotpStep(), now);
            mfaOk = step > 0 && consumeTotpStepAtomically(user.getId(), step);
        }

        if (!passOk || !mfaOk) {
            eventService.record(
                    user.getId(), user.getEmail(), sessionId,
                    "FRESH_AUTH_FAILED", RiskLevel.MEDIUM, session.getRiskScore(),
                    session.getIpAddress(), session.getDeviceLabel(), session.getLocationHint(),
                    "Fresh authentication failed for sensitive operation.",
                    user.getEmail(), Map.of("mfaEnabled", user.isMfaEnabled()), false
            );
            throw new BadRequestException("Fresh authentication failed. Check your password"
                    + (user.isMfaEnabled() ? " and 6-digit authenticator code." : "."));
        }

        session.setStatus(SessionStatus.ACTIVE);
        session.setRequiresStepUp(false);
        session.setMfaVerified(user.isMfaEnabled() || session.isMfaVerified());
        session.setLastVerifiedAt(now);
        session.setStepUpExpiresAt(now.plusSeconds(STEP_UP_WINDOW_SECONDS));
        session.setLastActivityAt(now);
        UserSession saved = sessionRepo.save(session);
        cachePut(saved);

        eventService.record(
                user.getId(), user.getEmail(), sessionId,
                "FRESH_AUTH_PASSED", RiskLevel.LOW, session.getRiskScore(),
                session.getIpAddress(), session.getDeviceLabel(), session.getLocationHint(),
                "Fresh authentication verified; 10-minute sensitive-operation window granted.",
                user.getEmail(), Map.of("mfaUsed", user.isMfaEnabled()), false
        );
        return saved;
    }

    /**
     * Elevates an existing session to STEP_UP_REQUIRED when runtime behavioural anomalies occur
     * (e.g., unusual confidential document burst or repeated blocked tool probes).
     */
    public UserSession escalateSessionRisk(String sessionId, int addedRisk, String reason, String eventType) {
        if (sessionId == null || sessionId.isBlank()) return null;
        UserSession session = sessionRepo.findById(sessionId).orElse(null);
        if (session == null || !isSessionUsable(session)) return null;

        int updatedScore = Math.min(100, session.getRiskScore() + addedRisk);
        session.setRiskScore(updatedScore);
        session.setRiskLevel(RiskLevel.fromScore(updatedScore));
        session.setStatus(SessionStatus.STEP_UP_REQUIRED);
        session.setRequiresStepUp(true);
        session.setStepUpExpiresAt(null);
        session.getRiskFactors().add(new UserSession.SessionRiskFactor(eventType, addedRisk, reason));
        UserSession saved = sessionRepo.save(session);
        cachePut(saved); // Immediately reflects escalated status

        eventService.record(
                saved.getUserId(), saved.getUserEmail(), saved.getId(),
                eventType, saved.getRiskLevel(), updatedScore,
                saved.getIpAddress(), saved.getDeviceLabel(), saved.getLocationHint(),
                reason, saved.getUserEmail(), Map.of("addedRisk", addedRisk), true
        );
        return saved;
    }

    /**
     * Atomically revokes a single session and immediately evicts it from the cache.
     */
    public UserSession revokeSession(String sessionId, String actorEmail, String reason) {
        UserSession revoked = revokeSessionAtomically(sessionId, actorEmail, reason);
        sessionCache.remove(sessionId);
        if (revoked == null) {
            UserSession existing = sessionRepo.findById(sessionId)
                    .orElseThrow(() -> new ResourceNotFoundException("Session not found."));
            return existing;
        }
        eventService.record(
                revoked.getUserId(), revoked.getUserEmail(), revoked.getId(),
                "SESSION_REVOKED", RiskLevel.MEDIUM, revoked.getRiskScore(),
                revoked.getIpAddress(), revoked.getDeviceLabel(), revoked.getLocationHint(),
                "Session revoked by " + actorEmail + ". Reason: " + (reason != null ? reason : "User/admin request"),
                actorEmail, Map.of("reason", reason != null ? reason : "manual_revocation"),
                !actorEmail.equalsIgnoreCase(revoked.getUserEmail())
        );
        return revoked;
    }

    public int revokeAllUserSessions(String userId, String actorEmail, String reason) {
        List<UserSession> sessions = sessionRepo.findByUserIdAndStatusIn(
                userId, List.of(SessionStatus.ACTIVE, SessionStatus.STEP_UP_REQUIRED)
        );
        int count = 0;
        String userEmail = userId;
        for (UserSession s : sessions) {
            userEmail = s.getUserEmail();
            if (revokeSessionAtomically(s.getId(), actorEmail, reason) != null) {
                count++;
            }
            sessionCache.remove(s.getId());
        }
        if (count > 0) {
            eventService.record(
                    userId, userEmail, null,
                    "ALL_SESSIONS_REVOKED", RiskLevel.HIGH, 80,
                    "server", "All Devices", "server",
                    "Terminated " + count + " active session(s) for account by " + actorEmail + ". Reason: " + reason,
                    actorEmail, Map.of("revokedCount", count, "reason", reason != null ? reason : "account_termination"),
                    true
            );
        }
        return count;
    }

    public List<UserSession> listUserSessions(String userId) {
        return sessionRepo.findByUserIdOrderByCreatedAtDesc(userId);
    }

    public List<UserSession> listAllSessions() {
        return sessionRepo.findAllByOrderByCreatedAtDesc();
    }

    public void evictCache(String sessionId) {
        if (sessionId != null) sessionCache.remove(sessionId);
    }

    private void cachePut(UserSession session) {
        if (session == null || session.getId() == null) return;
        if (sessionCache.size() > MAX_CACHE_ENTRIES) {
            sessionCache.clear();
        }
        sessionCache.put(session.getId(), new CachedSession(session, System.currentTimeMillis()));
    }

    private boolean consumeTotpStepAtomically(String userId, long newStep) {
        if (mongoTemplate != null) {
            Query q = new Query(Criteria.where("_id").is(userId).and("lastUsedTotpStep").lt(newStep));
            Update u = new Update().set("lastUsedTotpStep", newStep);
            User updated = mongoTemplate.findAndModify(q, u, FindAndModifyOptions.options().returnNew(true), User.class);
            return updated != null;
        }
        Object lock = fallbackLocks.computeIfAbsent("totp:" + userId, k -> new Object());
        synchronized (lock) {
            User u = userRepo.findById(userId).orElse(null);
            if (u == null || u.getLastUsedTotpStep() >= newStep) return false;
            u.setLastUsedTotpStep(newStep);
            userRepo.save(u);
            return true;
        }
    }

    private StepUpChallenge consumeChallengeAtomically(String challengeId, Instant now) {
        if (mongoTemplate != null) {
            Query q = new Query(Criteria.where("_id").is(challengeId)
                    .and("status").is("PENDING")
                    .and("expiresAt").gt(now));
            Update u = new Update().set("status", "VERIFIED").set("consumedAt", now);
            return mongoTemplate.findAndModify(q, u, FindAndModifyOptions.options().returnNew(true), StepUpChallenge.class);
        }
        Object lock = fallbackLocks.computeIfAbsent("ch:" + challengeId, k -> new Object());
        synchronized (lock) {
            StepUpChallenge ch = challengeRepo.findById(challengeId).orElse(null);
            if (ch == null || !"PENDING".equals(ch.getStatus())) return null;
            if (ch.getExpiresAt() != null && now.isAfter(ch.getExpiresAt())) return null;
            ch.setStatus("VERIFIED");
            ch.setConsumedAt(now);
            return challengeRepo.save(ch);
        }
    }

    private int incrementChallengeAttemptsAtomically(String challengeId, int maxAttempts) {
        if (mongoTemplate != null) {
            Query q = new Query(Criteria.where("_id").is(challengeId).and("status").is("PENDING"));
            Update u = new Update().inc("attempts", 1);
            StepUpChallenge updated = mongoTemplate.findAndModify(
                    q, u, FindAndModifyOptions.options().returnNew(true), StepUpChallenge.class
            );
            if (updated == null) return maxAttempts;
            if (updated.getAttempts() >= maxAttempts) {
                mongoTemplate.findAndModify(
                        new Query(Criteria.where("_id").is(challengeId).and("status").is("PENDING")),
                        new Update().set("status", "FAILED"),
                        StepUpChallenge.class
                );
            }
            return updated.getAttempts();
        }
        Object lock = fallbackLocks.computeIfAbsent("ch:" + challengeId, k -> new Object());
        synchronized (lock) {
            StepUpChallenge ch = challengeRepo.findById(challengeId).orElse(null);
            if (ch == null) return maxAttempts;
            int next = ch.getAttempts() + 1;
            ch.setAttempts(next);
            if (next >= maxAttempts) ch.setStatus("FAILED");
            challengeRepo.save(ch);
            return next;
        }
    }

    private UserSession revokeSessionAtomically(String sessionId, String actor, String reason) {
        Instant now = Instant.now();
        if (mongoTemplate != null) {
            Query q = new Query(Criteria.where("_id").is(sessionId).and("status").ne(SessionStatus.REVOKED));
            Update u = new Update()
                    .set("status", SessionStatus.REVOKED)
                    .set("revokedAt", now)
                    .set("revokedBy", actor)
                    .set("revocationReason", reason != null ? reason : "Revoked");
            return mongoTemplate.findAndModify(q, u, FindAndModifyOptions.options().returnNew(true), UserSession.class);
        }
        Object lock = fallbackLocks.computeIfAbsent("sess:" + sessionId, k -> new Object());
        synchronized (lock) {
            UserSession s = sessionRepo.findById(sessionId).orElse(null);
            if (s == null || s.getStatus() == SessionStatus.REVOKED) return null;
            s.setStatus(SessionStatus.REVOKED);
            s.setRevokedAt(now);
            s.setRevokedBy(actor);
            s.setRevocationReason(reason != null ? reason : "Revoked");
            return sessionRepo.save(s);
        }
    }
}
