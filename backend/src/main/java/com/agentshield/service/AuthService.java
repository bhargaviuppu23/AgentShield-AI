package com.agentshield.service;

import com.agentshield.dto.AuthResponse;
import com.agentshield.dto.LoginRequest;
import com.agentshield.dto.RegisterRequest;
import com.agentshield.dto.UserResponse;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.Role;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.StepUpChallenge;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.repository.UserRepository;
import com.agentshield.security.JwtService;
import com.agentshield.security.RequestMetadataResolver.ClientContext;
import com.agentshield.security.TotpService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final SessionRiskService riskService;
    private final SessionManagementService sessionService;
    private final SessionSecurityEventService eventService;
    private final TotpService totpService;

    @Autowired
    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            SessionRiskService riskService,
            SessionManagementService sessionService,
            SessionSecurityEventService eventService,
            TotpService totpService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.riskService = riskService;
        this.sessionService = sessionService;
        this.eventService = eventService;
        this.totpService = totpService;
    }

    public AuthResponse register(RegisterRequest request) {
        return register(request, null);
    }

    public AuthResponse register(RegisterRequest request, ClientContext ctx) {
        String normalizedEmail = request.getEmail().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new BadRequestException("An account with this email already exists");
        }

        User user = new User();
        user.setName(request.getName().trim());
        user.setEmail(normalizedEmail);
        user.setPassword(passwordEncoder.encode(request.getPassword()));

        // First registered user becomes ADMIN; subsequent registrations default to SECURITY_ANALYST
        boolean isFirstUser = userRepository.count() == 0;
        user.setRole(isFirstUser ? Role.ADMIN : Role.SECURITY_ANALYST);

        if (ctx != null) {
            user.getKnownDeviceHashes().add(ctx.deviceIdHash());
            user.setLastLoginAt(Instant.now());
            user.setLastLoginIp(ctx.ipAddress());
            user.setLastLoginLocation(ctx.locationHint());
        }

        User saved = userRepository.save(user);
        if (ctx != null && riskService != null && sessionService != null) {
            SessionRiskService.LoginRiskAssessment risk = new SessionRiskService.LoginRiskAssessment(
                    0, RiskLevel.LOW, com.agentshield.enums.SessionStatus.ACTIVE, false, true,
                    List.of(new UserSession.SessionRiskFactor("Initial Registration", 0, "Account registered and initial device baselined."))
            );
            UserSession session = sessionService.createSession(saved, ctx, risk);
            String token = jwtService.generateToken(saved, session.getId());
            return buildAuthResponse(token, saved, session, null);
        }

        String token = jwtService.generateToken(saved);
        return new AuthResponse(token, UserResponse.from(saved));
    }

    public AuthResponse login(LoginRequest request) {
        return login(request, null);
    }

    public AuthResponse login(LoginRequest request, ClientContext ctx) {
        String normalizedEmail = request.getEmail().trim().toLowerCase();
        User user = userRepository.findByEmailIgnoreCase(normalizedEmail).orElse(null);

        if (user == null || !passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            if (eventService != null) {
                eventService.record(
                        user != null ? user.getId() : null,
                        normalizedEmail,
                        null,
                        "LOGIN_FAILED",
                        RiskLevel.MEDIUM,
                        25,
                        ctx != null ? ctx.ipAddress() : "unknown",
                        ctx != null ? ctx.deviceLabel() : "unknown",
                        ctx != null ? ctx.locationHint() : "unknown",
                        "Failed login attempt for account '" + normalizedEmail + "'.",
                        normalizedEmail,
                        Map.of("accountExists", user != null),
                        false
                );
            }
            throw new BadCredentialsException("Invalid email or password");
        }

        if (ctx == null || riskService == null || sessionService == null) {
            String token = jwtService.generateToken(user);
            return new AuthResponse(token, UserResponse.from(user));
        }

        Instant now = Instant.now();
        SessionRiskService.LoginRiskAssessment risk = riskService.evaluateLogin(user, ctx, now);
        UserSession session = sessionService.createSession(user, ctx, risk);
        StepUpChallenge challenge = null;

        if (risk.requiresStepUp()) {
            challenge = sessionService.issueChallenge(user, session);
            if (eventService != null) {
                eventService.record(
                        user.getId(), user.getEmail(), session.getId(),
                        risk.level() == RiskLevel.HIGH || risk.level() == RiskLevel.CRITICAL ? "LOGIN_SUSPICIOUS" : "STEP_UP_REQUIRED",
                        risk.level(), risk.score(),
                        ctx.ipAddress(), ctx.deviceLabel(), ctx.locationHint(),
                        "Suspicious or elevated-risk login (score " + risk.score() + "/100, " + risk.level() + "). Additional verification required before sensitive operations.",
                        user.getEmail(),
                        Map.of("challengeId", challenge.getId(), "method", challenge.getMethod(), "factorCount", risk.factors().size()),
                        risk.score() >= 45
                );
            }
        } else {
            // Update baseline on clean LOW-risk login
            user.getKnownDeviceHashes().add(ctx.deviceIdHash());
            user.setLastLoginAt(now);
            user.setLastLoginIp(ctx.ipAddress());
            user.setLastLoginLocation(ctx.locationHint());
            userRepository.save(user);

            if (eventService != null) {
                eventService.record(
                        user.getId(), user.getEmail(), session.getId(),
                        "LOGIN_SUCCESS", RiskLevel.LOW, risk.score(),
                        ctx.ipAddress(), ctx.deviceLabel(), ctx.locationHint(),
                        "Normal login from " + ctx.deviceLabel() + " (risk " + risk.score() + "/100).",
                        user.getEmail(), Map.of("trustedDevice", risk.knownDevice()), false
                );
            }
        }

        String token = jwtService.generateToken(user, session.getId());
        return buildAuthResponse(token, user, session, challenge);
    }

    public Map<String, Object> beginMfaEnrollment(String email) {
        User user = getByEmail(email);
        String secret = totpService.generateBase32Secret();
        user.setTotpSecretEncrypted(totpService.encryptSecret(secret));
        user.setMfaEnabled(false); // Activated only after user proves a valid 6-digit code
        userRepository.save(user);

        // Return secret ONCE during initial enrollment only; never stored plaintext or returned again
        return Map.of(
                "secret", secret,
                "otpauthUri", totpService.buildOtpAuthUri("AgentShield AI", user.getEmail(), secret),
                "message", "Scan with your authenticator app and confirm with a 6-digit code. This secret will not be shown again."
        );
    }

    public UserResponse confirmMfaEnrollment(String email, String totpCode) {
        User user = getByEmail(email);
        if (user.getTotpSecretEncrypted() == null || user.getTotpSecretEncrypted().isBlank()) {
            throw new BadRequestException("Start MFA enrollment first.");
        }
        long step = totpService.verifyAndReturnStep(user.getTotpSecretEncrypted(), totpCode, user.getLastUsedTotpStep(), Instant.now());
        if (step <= 0) {
            throw new BadRequestException("Invalid 6-digit authenticator code.");
        }
        user.setMfaEnabled(true);
        user.setLastUsedTotpStep(step);
        User saved = userRepository.save(user);
        if (eventService != null) {
            eventService.record(saved.getId(), saved.getEmail(), null, "MFA_ENROLLED",
                    RiskLevel.LOW, 0, null, null, null, "TOTP MFA enabled on account.", saved.getEmail(), Map.of(), false);
        }
        return UserResponse.from(saved);
    }

    public UserResponse disableMfa(String email, String password, String totpCode) {
        User user = getByEmail(email);
        if (password == null || !passwordEncoder.matches(password, user.getPassword())) {
            throw new BadRequestException("Password verification required to disable MFA.");
        }
        if (user.isMfaEnabled()) {
            long step = totpService.verifyAndReturnStep(user.getTotpSecretEncrypted(), totpCode, user.getLastUsedTotpStep(), Instant.now());
            if (step <= 0) {
                throw new BadRequestException("Valid 6-digit authenticator code required to disable MFA.");
            }
            user.setLastUsedTotpStep(step);
        }
        user.setMfaEnabled(false);
        user.setTotpSecretEncrypted(null);
        User saved = userRepository.save(user);
        if (eventService != null) {
            eventService.record(saved.getId(), saved.getEmail(), null, "MFA_DISABLED",
                    RiskLevel.MEDIUM, 40, null, null, null, "TOTP MFA disabled by user after verification.", saved.getEmail(), Map.of(), true);
        }
        return UserResponse.from(saved);
    }

    public User getByEmail(String email) {
        return userRepository.findByEmailIgnoreCase(email)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    public UserResponse getProfile(String email) {
        return UserResponse.from(getByEmail(email));
    }

    public List<UserResponse> listAllUsers() {
        return userRepository.findAll().stream().map(UserResponse::from).toList();
    }

    public UserResponse updateRole(String userId, Role role) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        user.setRole(role);
        return UserResponse.from(userRepository.save(user));
    }

    public UserResponse updatePreferences(String email, Map<String, Object> preferences) {
        User user = getByEmail(email);
        if (preferences != null) {
            user.getPreferences().putAll(preferences);
        }
        return UserResponse.from(userRepository.save(user));
    }

    private AuthResponse buildAuthResponse(String token, User user, UserSession session, StepUpChallenge challenge) {
        AuthResponse res = new AuthResponse(token, UserResponse.from(user));
        res.setSessionId(session.getId());
        res.setSessionStatus(session.getStatus());
        res.setRiskScore(session.getRiskScore());
        res.setRiskLevel(session.getRiskLevel());
        res.setRiskFactors(session.getRiskFactors());
        res.setRequiresStepUp(session.isRequiresStepUp());
        if (challenge != null) {
            res.setChallengeId(challenge.getId());
            res.setChallengeMethod(challenge.getMethod());
        }
        return res;
    }
}
