package com.agentshield.controller;

import com.agentshield.dto.AuthResponse;
import com.agentshield.dto.LoginRequest;
import com.agentshield.dto.RegisterRequest;
import com.agentshield.dto.UserResponse;
import com.agentshield.exception.BadRequestException;
import com.agentshield.model.StepUpChallenge;
import com.agentshield.model.User;
import com.agentshield.model.UserSession;
import com.agentshield.security.RequestMetadataResolver;
import com.agentshield.security.SessionContext;
import com.agentshield.security.SessionSecurityGuard;
import com.agentshield.service.AuthService;
import com.agentshield.service.SessionManagementService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Risk-based login, TOTP MFA, step-up verification, fresh auth, and session revocation")
public class AuthController {

    private final AuthService authService;
    private final SessionManagementService sessionService;
    private final SessionSecurityGuard sessionGuard;
    private final RequestMetadataResolver metadataResolver;

    public AuthController(
            AuthService authService,
            SessionManagementService sessionService,
            SessionSecurityGuard sessionGuard,
            RequestMetadataResolver metadataResolver
    ) {
        this.authService = authService;
        this.sessionService = sessionService;
        this.sessionGuard = sessionGuard;
        this.metadataResolver = metadataResolver;
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new user and create initial trusted session baseline")
    public ResponseEntity<AuthResponse> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest httpReq
    ) {
        var ctx = metadataResolver.resolve(httpReq, httpReq.getHeader("X-Device-Id"));
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request, ctx));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate user with risk-based login evaluation and issue session-aware JWT")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpReq
    ) {
        var ctx = metadataResolver.resolve(httpReq, request.getDeviceId());
        return ResponseEntity.ok(authService.login(request, ctx));
    }

    @PostMapping("/logout")
    @Operation(summary = "Immediately revoke the caller's current server-side session")
    public ResponseEntity<Map<String, String>> logout(Authentication auth, HttpServletRequest httpReq) {
        SessionContext ctx = sessionGuard.getContext(httpReq);
        if (ctx != null && ctx.sessionId() != null) {
            sessionService.revokeSession(ctx.sessionId(), auth.getName(), "User logout");
        }
        return ResponseEntity.ok(Map.of("message", "Session revoked and logged out successfully."));
    }

    @GetMapping("/me")
    @Operation(summary = "Get current authenticated user profile and live session security status")
    public ResponseEntity<Map<String, Object>> me(Authentication authentication, HttpServletRequest httpReq) {
        UserResponse profile = authService.getProfile(authentication.getName());
        SessionContext ctx = sessionGuard.getContext(httpReq);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", profile.getId());
        out.put("name", profile.getName());
        out.put("email", profile.getEmail());
        out.put("role", profile.getRole());
        out.put("preferences", profile.getPreferences());
        out.put("mfaEnabled", profile.isMfaEnabled());
        out.put("lastLoginAt", profile.getLastLoginAt());
        out.put("createdAt", profile.getCreatedAt());
        if (ctx != null) {
            out.put("sessionId", ctx.sessionId());
            out.put("sessionStatus", ctx.status() != null ? ctx.status().name() : "UNKNOWN");
            out.put("sessionRiskScore", ctx.riskScore());
            out.put("sessionRiskLevel", ctx.riskLevel() != null ? ctx.riskLevel().name() : "LOW");
            out.put("requiresStepUp", ctx.isStepUpRequired());
            out.put("mfaVerified", ctx.mfaVerified());
            out.put("freshAuthActive", ctx.isFreshlyAuthenticated(SessionManagementService.FRESH_AUTH_WINDOW_SECONDS));
            out.put("legacyToken", ctx.legacyToken());
        }
        return ResponseEntity.ok(out);
    }

    @PostMapping("/step-up/challenge")
    @Operation(summary = "Issue a single-use expiring verification challenge for the current session")
    public ResponseEntity<Map<String, Object>> issueChallenge(Authentication auth, HttpServletRequest httpReq) {
        SessionContext ctx = sessionGuard.getContext(httpReq);
        if (ctx == null || ctx.sessionId() == null) {
            throw new BadRequestException("Legacy token cannot create a step-up challenge. Please sign in again.");
        }
        User user = authService.getByEmail(auth.getName());
        UserSession session = sessionService.getSessionForAuth(ctx.sessionId())
                .orElseThrow(() -> new BadRequestException("Active session not found."));
        StepUpChallenge ch = sessionService.issueChallenge(user, session);
        return ResponseEntity.ok(Map.of(
                "challengeId", ch.getId(),
                "method", ch.getMethod(),
                "expiresAt", ch.getExpiresAt().toString(),
                "maxAttempts", ch.getMaxAttempts()
        ));
    }

    @PostMapping("/step-up/verify")
    @Operation(summary = "Verify additional authentication challenge (TOTP MFA or password re-auth)")
    public ResponseEntity<Map<String, Object>> verifyStepUp(
            @RequestBody Map<String, String> body,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        SessionContext ctx = sessionGuard.getContext(httpReq);
        if (ctx == null || ctx.sessionId() == null) {
            throw new BadRequestException("No active session found. Please sign in again.");
        }
        User user = authService.getByEmail(auth.getName());
        String challengeId = body.get("challengeId");
        if (challengeId == null || challengeId.isBlank()) {
            throw new BadRequestException("challengeId is required.");
        }
        UserSession updated = sessionService.verifyStepUpChallenge(
                challengeId.trim(),
                ctx.sessionId(),
                user.getId(),
                body.get("password"),
                body.get("totpCode")
        );
        return ResponseEntity.ok(Map.of(
                "sessionId", updated.getId(),
                "sessionStatus", updated.getStatus().name(),
                "requiresStepUp", updated.isRequiresStepUp(),
                "mfaVerified", updated.isMfaVerified(),
                "freshAuthExpiresAt", updated.getStepUpExpiresAt() != null ? updated.getStepUpExpiresAt().toString() : ""
        ));
    }

    @PostMapping("/fresh-auth")
    @Operation(summary = "Re-authenticate for a 10-minute window to execute highly sensitive operations")
    public ResponseEntity<Map<String, Object>> freshAuth(
            @RequestBody Map<String, String> body,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        SessionContext ctx = sessionGuard.getContext(httpReq);
        if (ctx == null || ctx.sessionId() == null) {
            throw new BadRequestException("Please sign in again to establish a secure session.");
        }
        User user = authService.getByEmail(auth.getName());
        UserSession updated = sessionService.performFreshAuth(
                ctx.sessionId(), user.getId(), body.get("password"), body.get("totpCode")
        );
        return ResponseEntity.ok(Map.of(
                "sessionId", updated.getId(),
                "sessionStatus", updated.getStatus().name(),
                "freshAuthActive", true,
                "stepUpExpiresAt", updated.getStepUpExpiresAt().toString()
        ));
    }

    @PostMapping("/mfa/enroll")
    @Operation(summary = "Begin TOTP MFA enrollment (returns secret ONCE; never exposed again)")
    public ResponseEntity<Map<String, Object>> enrollMfa(Authentication auth) {
        return ResponseEntity.ok(authService.beginMfaEnrollment(auth.getName()));
    }

    @PostMapping("/mfa/confirm")
    @Operation(summary = "Confirm TOTP MFA enrollment with a valid 6-digit authenticator code")
    public ResponseEntity<UserResponse> confirmMfa(@RequestBody Map<String, String> body, Authentication auth) {
        return ResponseEntity.ok(authService.confirmMfaEnrollment(auth.getName(), body.get("totpCode")));
    }

    @PostMapping("/mfa/disable")
    @Operation(summary = "Disable TOTP MFA (requires password + valid TOTP code)")
    public ResponseEntity<UserResponse> disableMfa(@RequestBody Map<String, String> body, Authentication auth) {
        return ResponseEntity.ok(authService.disableMfa(auth.getName(), body.get("password"), body.get("totpCode")));
    }
}
