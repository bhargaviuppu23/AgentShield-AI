package com.agentshield.controller;

import com.agentshield.dto.UpdateRoleRequest;
import com.agentshield.dto.UserResponse;
import com.agentshield.service.AuthService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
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

    public UserController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "List all registered users (ADMIN only)")
    public ResponseEntity<List<UserResponse>> listUsers() {
        return ResponseEntity.ok(authService.listAllUsers());
    }

    @PatchMapping("/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Update user role (ADMIN only)")
    public ResponseEntity<UserResponse> updateRole(@PathVariable String id, @Valid @RequestBody UpdateRoleRequest request) {
        return ResponseEntity.ok(authService.updateRole(id, request.getRole()));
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
