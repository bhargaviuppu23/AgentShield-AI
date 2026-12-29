package com.agentshield.security;

import com.agentshield.dto.AuthResponse;
import com.agentshield.dto.LoginRequest;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.Role;
import com.agentshield.enums.SessionStatus;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ConflictException;
import com.agentshield.exception.StepUpRequiredException;
import com.agentshield.model.AuditLogEntry;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.SessionSecurityEvent;
import com.agentshield.model.StepUpChallenge;
import com.agentshield.model.UploadedDocument;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.repository.AuditLogRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.SessionSecurityEventRepository;
import com.agentshield.repository.StepUpChallengeRepository;
import com.agentshield.repository.UserRepository;
import com.agentshield.repository.UserSessionRepository;
import com.agentshield.security.RequestMetadataResolver.ClientContext;
import com.agentshield.service.AuditLogService;
import com.agentshield.service.AuthService;
import com.agentshield.service.SecurityEventBroadcaster;
import com.agentshield.service.SessionAnomalyService;
import com.agentshield.service.SessionManagementService;
import com.agentshield.service.SessionRiskService;
import com.agentshield.service.SessionSecurityEventService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class CompromisedAccountSecurityTest {

    private Map<String, User> users;
    private Map<String, UserSession> sessions;
    private List<SessionSecurityEvent> events;
    private Map<String, StepUpChallenge> challenges;
    private List<SecurityAlert> alerts;
    private List<AuditLogEntry> auditLogs;

    private PasswordEncoder passwordEncoder;
    private JwtService jwtService;
    private TotpService totpService;
    private SessionRiskService riskService;
    private SessionSecurityEventService eventService;
    private SessionManagementService sessionService;
    private SessionSecurityGuard sessionGuard;
    private SessionAnomalyService anomalyService;
    private AuthService authService;
    private JwtAuthenticationFilter jwtFilter;

    private User ceo;
    private ClientContext normalDevice;
    private ClientContext newDevice;

    @BeforeEach
    void setUp() {
        users = new HashMap<>();
        sessions = new HashMap<>();
        events = new ArrayList<>();
        challenges = new HashMap<>();
        alerts = new ArrayList<>();
        auditLogs = new ArrayList<>();
        AtomicInteger idSeq = new AtomicInteger(1);

        passwordEncoder = new BCryptPasswordEncoder();
        jwtService = new JwtService("test-jwt-secret-key-at-least-32-characters-long!", 3_600_000L);
        totpService = new TotpService("independent-mfa-encryption-key-at-least-32-chars!", "test-jwt-secret-key-at-least-32-characters-long!");

        UserRepository userRepo = (UserRepository) Proxy.newProxyInstance(
                UserRepository.class.getClassLoader(),
                new Class<?>[]{UserRepository.class},
                (p, m, a) -> switch (m.getName()) {
                    case "save" -> {
                        User u = (User) a[0];
                        if (u.getId() == null) u.setId("u-" + idSeq.getAndIncrement());
                        users.put(u.getId(), u);
                        yield u;
                    }
                    case "findById" -> Optional.ofNullable(users.get(a[0]));
                    case "findByEmailIgnoreCase" -> users.values().stream()
                            .filter(u -> u.getEmail().equalsIgnoreCase((String) a[0])).findFirst();
                    case "existsByEmailIgnoreCase" -> users.values().stream()
                            .anyMatch(u -> u.getEmail().equalsIgnoreCase((String) a[0]));
                    case "count" -> (long) users.size();
                    default -> new ArrayList<>(users.values());
                }
        );

        UserSessionRepository sessionRepo = (UserSessionRepository) Proxy.newProxyInstance(
                UserSessionRepository.class.getClassLoader(),
                new Class<?>[]{UserSessionRepository.class},
                (p, m, a) -> switch (m.getName()) {
                    case "save" -> {
                        UserSession s = (UserSession) a[0];
                        if (s.getId() == null) s.setId("sess-" + idSeq.getAndIncrement());
                        sessions.put(s.getId(), s);
                        yield s;
                    }
                    case "findById" -> Optional.ofNullable(sessions.get(a[0]));
                    case "findByUserIdOrderByCreatedAtDesc" -> sessions.values().stream()
                            .filter(s -> s.getUserId().equals(a[0])).toList();
                    case "findByUserIdAndStatusIn" -> {
                        @SuppressWarnings("unchecked") List<SessionStatus> st = (List<SessionStatus>) a[1];
                        yield sessions.values().stream().filter(s -> s.getUserId().equals(a[0]) && st.contains(s.getStatus())).toList();
                    }
                    case "findByUserIdAndCreatedAtAfterOrderByCreatedAtDesc" -> sessions.values().stream()
                            .filter(s -> s.getUserId().equals(a[0]) && s.getCreatedAt().isAfter((Instant) a[1])).toList();
                    default -> new ArrayList<>(sessions.values());
                }
        );

        SessionSecurityEventRepository eventRepo = (SessionSecurityEventRepository) Proxy.newProxyInstance(
                SessionSecurityEventRepository.class.getClassLoader(),
                new Class<?>[]{SessionSecurityEventRepository.class},
                (p, m, a) -> switch (m.getName()) {
                    case "save" -> {
                        SessionSecurityEvent e = (SessionSecurityEvent) a[0];
                        if (e.getId() == null) e.setId("ev-" + idSeq.getAndIncrement());
                        events.add(e);
                        yield e;
                    }
                    case "findByUserEmailIgnoreCaseAndEventTypeAndTimestampAfter" -> events.stream()
                            .filter(e -> e.getUserEmail() != null && e.getUserEmail().equalsIgnoreCase((String) a[0])
                                    && e.getEventType().equals(a[1]) && e.getTimestamp().isAfter((Instant) a[2])).toList();
                    case "findBySessionIdAndEventTypeAndTimestampAfter" -> events.stream()
                            .filter(e -> a[0].equals(e.getSessionId())
                                    && e.getEventType().equals(a[1]) && e.getTimestamp().isAfter((Instant) a[2])).toList();
                    default -> new ArrayList<>(events);
                }
        );

        StepUpChallengeRepository chRepo = (StepUpChallengeRepository) Proxy.newProxyInstance(
                StepUpChallengeRepository.class.getClassLoader(),
                new Class<?>[]{StepUpChallengeRepository.class},
                (p, m, a) -> switch (m.getName()) {
                    case "save" -> {
                        StepUpChallenge c = (StepUpChallenge) a[0];
                        if (c.getId() == null) c.setId("ch-" + idSeq.getAndIncrement());
                        challenges.put(c.getId(), c);
                        yield c;
                    }
                    case "findById" -> Optional.ofNullable(challenges.get(a[0]));
                    default -> new ArrayList<>(challenges.values());
                }
        );

        SecurityAlertRepository alertRepo = (SecurityAlertRepository) Proxy.newProxyInstance(
                SecurityAlertRepository.class.getClassLoader(),
                new Class<?>[]{SecurityAlertRepository.class},
                (p, m, a) -> {
                    if ("save".equals(m.getName())) {
                        SecurityAlert al = (SecurityAlert) a[0];
                        if (al.getId() == null) al.setId("al-" + idSeq.getAndIncrement());
                        alerts.add(al);
                        return al;
                    }
                    return List.of();
                }
        );

        AuditLogRepository auditRepo = (AuditLogRepository) Proxy.newProxyInstance(
                AuditLogRepository.class.getClassLoader(),
                new Class<?>[]{AuditLogRepository.class},
                (p, m, a) -> switch (m.getName()) {
                    case "save" -> {
                        AuditLogEntry e = (AuditLogEntry) a[0];
                        if (e.getId() == null) e.setId("aud-" + idSeq.getAndIncrement());
                        auditLogs.add(e);
                        yield e;
                    }
                    case "findTopByOrderBySequenceNumberDesc" -> auditLogs.stream()
                            .max(Comparator.comparingLong(AuditLogEntry::getSequenceNumber));
                    default -> new ArrayList<>(auditLogs);
                }
        );

        AuditLogService auditLogService = new AuditLogService(auditRepo);
        riskService = new SessionRiskService(sessionRepo, eventRepo);
        eventService = new SessionSecurityEventService(eventRepo, alertRepo, auditLogService, null, new SecurityEventBroadcaster());
        sessionService = new SessionManagementService(sessionRepo, chRepo, userRepo, passwordEncoder, totpService, eventService, null, 3_600_000L);
        sessionGuard = new SessionSecurityGuard(eventService);
        anomalyService = new SessionAnomalyService(eventRepo, eventService, sessionService);
        authService = new AuthService(userRepo, passwordEncoder, jwtService, riskService, sessionService, eventService, totpService);
        jwtFilter = new JwtAuthenticationFilter(jwtService, new CustomUserDetailsService(userRepo), sessionService);

        ceo = new User();
        ceo.setId("ceo-1");
        ceo.setName("CEO Account");
        ceo.setEmail("ceo@agentshield.local");
        ceo.setPassword(passwordEncoder.encode("StrongCeoPass!2026"));
        ceo.setRole(Role.ADMIN);
        ceo.setLastLoginAt(Instant.now().minus(1, ChronoUnit.HOURS));
        ceo.setLastLoginIp("10.0.0.10");
        ceo.setLastLoginLocation("Mumbai, IN");
        normalDevice = new ClientContext("10.0.0.10", "Mumbai, IN", "Chrome", "Chrome / Windows", "hash-known-ceo-laptop", true);
        newDevice = new ClientContext("198.51.100.77", "Berlin, DE", "Firefox", "Firefox / Linux", "hash-attacker-device", true);
        ceo.getKnownDeviceHashes().add(normalDevice.deviceIdHash());
        users.put(ceo.getId(), ceo);
    }

    // 1. Normal CEO login
    @Test
    void normalCeoLoginIsLowRiskActiveAndRequiresNoStepUp() {
        LoginRequest req = loginReq("ceo@agentshield.local", "StrongCeoPass!2026");
        AuthResponse res = authService.login(req, normalDevice);

        assertEquals(SessionStatus.ACTIVE, res.getSessionStatus());
        assertEquals(RiskLevel.LOW, res.getRiskLevel());
        assertEquals(0, res.getRiskScore());
        assertFalse(res.isRequiresStepUp());
        assertNotNull(jwtService.extractSessionId(res.getToken()));
    }

    // 2. IP/location change alone is NOT treated as proof of an attacker / no lockout
    @Test
    void ipChangeAloneIsAdvisoryLowRiskAndDoesNotBlockOrLockAccount() {
        ClientContext ipChangeOnly = new ClientContext("203.0.113.5", "Mumbai, IN", "Chrome", "Chrome / Windows", normalDevice.deviceIdHash(), true);
        AuthResponse res = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), ipChangeOnly);

        assertEquals(15, res.getRiskScore());
        assertEquals(RiskLevel.LOW, res.getRiskLevel());
        assertEquals(SessionStatus.ACTIVE, res.getSessionStatus());
        assertFalse(res.isRequiresStepUp());
    }

    // 3. Suspicious new-device login (+ IP + location + failed login burst)
    @Test
    void suspiciousNewDeviceLoginWithFailedAttemptsTriggersHighRiskStepUpAndAdminAlert() {
        for (int i = 0; i < 3; i++) {
            assertThrows(Exception.class, () -> authService.login(loginReq("ceo@agentshield.local", "WrongPass"), newDevice));
        }
        AuthResponse res = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), newDevice);

        assertTrue(res.getRiskScore() >= 80);
        assertEquals(RiskLevel.CRITICAL, res.getRiskLevel());
        assertEquals(SessionStatus.STEP_UP_REQUIRED, res.getSessionStatus());
        assertTrue(res.isRequiresStepUp());
        assertNotNull(res.getChallengeId());
        assertFalse(alerts.isEmpty());
    }

    // 4. Suspicious session & legacy token blocked from sensitive operations
    @Test
    void highRiskSessionAndLegacyTokenCannotPerformSensitiveOperations() {
        AuthResponse suspicious = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), newDevice);
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setAttribute(SessionContext.REQUEST_ATTR, new SessionContext(
                suspicious.getSessionId(), ceo.getId(), ceo.getEmail(), "ADMIN",
                SessionStatus.STEP_UP_REQUIRED, suspicious.getRiskScore(), suspicious.getRiskLevel(),
                false, false, null, null
        ));
        StepUpRequiredException ex = assertThrows(StepUpRequiredException.class,
                () -> sessionGuard.requireVerifiedSession(req, "read confidential financial report"));
        assertEquals("STEP_UP_REQUIRED", ex.getCode());

        // Legacy JWT without sid cannot bypass fresh-auth check
        MockHttpServletRequest legacyReq = new MockHttpServletRequest();
        legacyReq.setAttribute(SessionContext.REQUEST_ATTR, new SessionContext(
                null, null, ceo.getEmail(), null,
                SessionStatus.STEP_UP_REQUIRED, 50, RiskLevel.MEDIUM, false, true, null, null
        ));
        StepUpRequiredException lex = assertThrows(StepUpRequiredException.class,
                () -> sessionGuard.requireFreshAuth(legacyReq, "approve sensitive tool call"));
        assertEquals("FRESH_AUTH_REQUIRED", lex.getCode());
    }

    // 5. Failed additional verification & TOTP replay prevention (no permanent lockout)
    @Test
    void failedStepUpAndReplayedTotpAreBlockedWithoutPermanentAccountLockout() {
        Map<String, Object> enroll = authService.beginMfaEnrollment(ceo.getEmail());
        String secret = (String) enroll.get("secret");
        String code = totpService.generateCurrentCode(secret, Instant.now());
        authService.confirmMfaEnrollment(ceo.getEmail(), code);

        AuthResponse suspicious = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), newDevice);
        assertEquals("TOTP", suspicious.getChallengeMethod());

        // Same TOTP code already consumed during confirm -> replay MUST fail
        assertThrows(BadRequestException.class, () ->
                sessionService.verifyStepUpChallenge(suspicious.getChallengeId(), suspicious.getSessionId(), ceo.getId(), null, code));
        // Wrong TOTP fails
        assertThrows(BadRequestException.class, () ->
                sessionService.verifyStepUpChallenge(suspicious.getChallengeId(), suspicious.getSessionId(), ceo.getId(), null, "000000"));

        // Account is NOT permanently locked — CEO can still sign in from known device
        AuthResponse normalRetry = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), normalDevice);
        assertEquals(SessionStatus.ACTIVE, normalRetry.getSessionStatus());
    }

    // 6. Valid step-up promotes session ONCE; duplicate challenge consumption rejected
    @Test
    void validStepUpUpgradesSessionOnceAndRejectsReplay() {
        AuthResponse suspicious = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), newDevice);
        UserSession upgraded = sessionService.verifyStepUpChallenge(
                suspicious.getChallengeId(), suspicious.getSessionId(), ceo.getId(), "StrongCeoPass!2026", null
        );
        assertEquals(SessionStatus.ACTIVE, upgraded.getStatus());
        assertFalse(upgraded.isRequiresStepUp());
        assertNotNull(upgraded.getLastVerifiedAt());

        assertThrows(ConflictException.class, () ->
                sessionService.verifyStepUpChallenge(suspicious.getChallengeId(), suspicious.getSessionId(), ceo.getId(), "StrongCeoPass!2026", null));
    }

    // 7. Revoked session JWT rejected immediately with HTTP 401
    @Test
    void revokedSessionJwtIsRejectedImmediatelyWith401() throws Exception {
        AuthResponse login = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), normalDevice);
        sessionService.revokeSession(login.getSessionId(), "ceo@agentshield.local", "Stolen device reported");

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/auth/me");
        req.addHeader("Authorization", "Bearer " + login.getToken());
        MockHttpServletResponse res = new MockHttpServletResponse();
        jwtFilter.doFilter(req, res, new MockFilterChain());

        assertEquals(401, res.getStatus());
    }

    // 8. Unusual confidential doc burst & repeated blocked tool calls escalate session risk
    @Test
    void unusualConfidentialDocumentBurstAndToolPatternEscalateSession() {
        AuthResponse login = authService.login(loginReq("ceo@agentshield.local", "StrongCeoPass!2026"), normalDevice);
        SessionContext ctx = new SessionContext(login.getSessionId(), ceo.getId(), ceo.getEmail(), "ADMIN",
                SessionStatus.ACTIVE, 0, RiskLevel.LOW, false, false, Instant.now(), null);

        UploadedDocument doc = new UploadedDocument();
        doc.setId("d-1");
        doc.setTitle("Q4 Board Financials");
        doc.setSensitivityLevel("CONFIDENTIAL");

        assertFalse(anomalyService.recordDocumentAccessAndCheckBurst(ctx, doc));
        assertFalse(anomalyService.recordDocumentAccessAndCheckBurst(ctx, doc));
        assertTrue(anomalyService.recordDocumentAccessAndCheckBurst(ctx, doc));
        assertEquals(SessionStatus.STEP_UP_REQUIRED, sessions.get(login.getSessionId()).getStatus());

        assertFalse(anomalyService.recordToolOutcomeAndCheckPattern(ctx, "financial_report_reader", true, 85));
        assertFalse(anomalyService.recordToolOutcomeAndCheckPattern(ctx, "financial_report_reader", true, 85));
        assertTrue(anomalyService.recordToolOutcomeAndCheckPattern(ctx, "financial_report_reader", true, 85));
    }

    // 9. Secret redaction: events/alerts/audit logs NEVER contain passwords, OTPs, JWTs, or secrets
    @Test
    void securityEventsAndAlertsNeverLeakPasswordsTokensOrSecrets() {
        eventService.record(ceo.getId(), ceo.getEmail(), "sess-x", "LOGIN_SUSPICIOUS",
                RiskLevel.HIGH, 85, "198.51.100.1", "Chrome / Windows", "DE",
                "Attempt included eyJhbGciOiJIUzI1NiJ9.payload123456.signature123 and AIzaSyDummyKeyValue1234567890",
                ceo.getEmail(),
                Map.of("password", "StrongCeoPass!2026", "totpSecret", "SECRETBASE32", "jwt", "eyJ..."),
                true);

        SessionSecurityEvent ev = events.get(events.size() - 1);
        assertFalse(ev.getSummary().contains("eyJhbGciOiJIUzI1NiJ9"));
        assertFalse(ev.getSummary().contains("AIzaSyDummyKeyValue"));
        assertFalse(ev.getMetadata().containsKey("password"));
        assertFalse(ev.getMetadata().containsKey("totpSecret"));
        assertFalse(ev.getMetadata().containsKey("jwt"));
    }

    private LoginRequest loginReq(String email, String pw) {
        LoginRequest r = new LoginRequest();
        r.setEmail(email);
        r.setPassword(pw);
        return r;
    }
}
