package com.agentshield.controller;

import com.agentshield.dto.UpdateRoleRequest;
import com.agentshield.dto.UserResponse;
import com.agentshield.enums.RiskLevel;
import com.agentshield.security.SessionSecurityGuard;
import com.agentshield.service.AuthService;
import com.agentshield.service.SessionSecurityEventService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
@Tag(name = "Users & Preferences", description = "User administration and account preference APIs")
public class UserController {

    private final AuthService authService;
    private final SessionSecurityGuard sessionGuard;
    private final SessionSecurityEventService sessionEventService;

    public UserController(
            AuthService authService,
            SessionSecurityGuard sessionGuard,
            SessionSecurityEventService sessionEventService
    ) {
        this.authService = authService;
        this.sessionGuard = sessionGuard;
        this.sessionEventService = sessionEventService;
    }

    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "List all registered users (ADMIN only)")
    public ResponseEntity<List<UserResponse>> listUsers() {
        return ResponseEntity.ok(authService.listAllUsers());
    }

    @PatchMapping("/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Update user role (ADMIN + fresh auth)")
    public ResponseEntity<UserResponse> updateRole(
            @PathVariable String id,
            @Valid @RequestBody UpdateRoleRequest request,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        sessionGuard.requireFreshAuth(httpReq, "update user role");
        UserResponse updated = authService.updateRole(id, request.getRole());
        sessionEventService.record(id, updated.getEmail(), null, "ADMIN_ROLE_UPDATED",
                RiskLevel.HIGH, 60, null, null, null,
                "Admin changed role for '" + updated.getEmail() + "' to " + request.getRole().name() + ".",
                auth.getName(), Map.of("newRole", request.getRole().name()), true);
        return ResponseEntity.ok(updated);
    }

    @GetMapping("/preferences")
    @Operation(summary = "Get current user's security and notification preferences")
    public ResponseEntity<Map<String, Object>> getPreferences(Authentication authentication) {
        return ResponseEntity.ok(authService.getProfile(authentication.getName()).getPreferences());
    }

    @PutMapping("/preferences")
    @Operation(summary = "Update current user's security and notification preferences")
    public ResponseEntity<UserResponse> updatePreferences(
            Authentication authentication,
            @RequestBody Map<String, Object> preferences
    ) {
        return ResponseEntity.ok(authService.updatePreferences(authentication.getName(), preferences));
    }
}
