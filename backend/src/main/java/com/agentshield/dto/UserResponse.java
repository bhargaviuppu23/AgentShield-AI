package com.agentshield.dto;

import com.agentshield.enums.Role;
import com.agentshield.model.User;

import java.time.Instant;
import java.util.Map;

public class UserResponse {
    private String id;
    private String name;
    private String email;
    private Role role;
    private Map<String, Object> preferences;
    private boolean mfaEnabled;
    private Instant lastLoginAt;
    private Instant createdAt;

    public static UserResponse from(User user) {
        UserResponse dto = new UserResponse();
        dto.id = user.getId();
        dto.name = user.getName();
        dto.email = user.getEmail();
        dto.role = user.getRole();
        dto.preferences = user.getPreferences();
        dto.mfaEnabled = user.isMfaEnabled();
        dto.lastLoginAt = user.getLastLoginAt();
        dto.createdAt = user.getCreatedAt();
        return dto;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }
    public Map<String, Object> getPreferences() { return preferences; }
    public void setPreferences(Map<String, Object> preferences) { this.preferences = preferences; }
    public boolean isMfaEnabled() { return mfaEnabled; }
    public void setMfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
