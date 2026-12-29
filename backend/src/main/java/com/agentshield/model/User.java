package com.agentshield.model;

import com.agentshield.enums.Role;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

@Document(collection = "users")
public class User {

    @Id
    private String id;

    private String name;

    @Indexed(unique = true)
    private String email;

    private String password;

    private Role role;

    private Map<String, Object> preferences = new HashMap<>();

    // Additive MFA & compromised-account risk baseline fields (safe defaults for existing records)
    private boolean mfaEnabled;
    private String totpSecretEncrypted; // AES-256-GCM encrypted; NEVER returned in API responses
    private long lastUsedTotpStep;      // Atomic replay-prevention counter
    private Set<String> knownDeviceHashes = new HashSet<>();
    private Instant lastLoginAt;
    private String lastLoginIp;
    private String lastLoginLocation;

    private Instant createdAt;

    public User() {
        this.createdAt = Instant.now();
        this.preferences.put("emailAlerts", true);
        this.preferences.put("criticalAlertSound", false);
        this.preferences.put("strictMode", true);
        this.preferences.put("autoBlockHighRisk", true);
        this.preferences.put("requireApprovalForDestructive", true);
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }

    public Map<String, Object> getPreferences() { return preferences; }
    public void setPreferences(Map<String, Object> preferences) { this.preferences = preferences; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public boolean isMfaEnabled() { return mfaEnabled; }
    public void setMfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; }

    public String getTotpSecretEncrypted() { return totpSecretEncrypted; }
    public void setTotpSecretEncrypted(String totpSecretEncrypted) { this.totpSecretEncrypted = totpSecretEncrypted; }

    public long getLastUsedTotpStep() { return lastUsedTotpStep; }
    public void setLastUsedTotpStep(long lastUsedTotpStep) { this.lastUsedTotpStep = lastUsedTotpStep; }

    public Set<String> getKnownDeviceHashes() { return knownDeviceHashes; }
    public void setKnownDeviceHashes(Set<String> knownDeviceHashes) { this.knownDeviceHashes = knownDeviceHashes != null ? knownDeviceHashes : new HashSet<>(); }

    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }

    public String getLastLoginIp() { return lastLoginIp; }
    public void setLastLoginIp(String lastLoginIp) { this.lastLoginIp = lastLoginIp; }

    public String getLastLoginLocation() { return lastLoginLocation; }
    public void setLastLoginLocation(String lastLoginLocation) { this.lastLoginLocation = lastLoginLocation; }
}
