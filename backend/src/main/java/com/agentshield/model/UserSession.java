package com.agentshield.model;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "user_sessions")
public class UserSession {

    public record SessionRiskFactor(
            String factor,
            int score,
            String evidence
    ) {}

    @Id
    private String id;

    @Indexed
    private String userId;

    @Indexed
    private String userEmail;

    private String role;

    @Indexed
    private SessionStatus status = SessionStatus.ACTIVE;

    // Privacy-safe device / context metadata (never raw secrets, passwords, or JWTs)
    private String deviceIdHash;
    private String deviceLabel;
    private String ipAddress;
    private String locationHint;
    private String userAgentSummary;
    private boolean trustedDevice;
    private boolean proxyHeadersTrusted;

    // Risk-based authentication state
    private int riskScore;
    private RiskLevel riskLevel = RiskLevel.LOW;
    private List<SessionRiskFactor> riskFactors = new ArrayList<>();
    private boolean requiresStepUp;
    private boolean mfaVerified;
    private Instant lastVerifiedAt;
    private Instant stepUpExpiresAt;

    // Lifecycle & revocation
    private Instant createdAt;
    private Instant lastActivityAt;
    private Instant expiresAt;
    private Instant revokedAt;
    private String revokedBy;
    private String revocationReason;

    public UserSession() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.lastActivityAt = now;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    public SessionStatus getStatus() { return status; }
    public void setStatus(SessionStatus status) { this.status = status; }

    public String getDeviceIdHash() { return deviceIdHash; }
    public void setDeviceIdHash(String deviceIdHash) { this.deviceIdHash = deviceIdHash; }

    public String getDeviceLabel() { return deviceLabel; }
    public void setDeviceLabel(String deviceLabel) { this.deviceLabel = deviceLabel; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getLocationHint() { return locationHint; }
    public void setLocationHint(String locationHint) { this.locationHint = locationHint; }

    public String getUserAgentSummary() { return userAgentSummary; }
    public void setUserAgentSummary(String userAgentSummary) { this.userAgentSummary = userAgentSummary; }

    public boolean isTrustedDevice() { return trustedDevice; }
    public void setTrustedDevice(boolean trustedDevice) { this.trustedDevice = trustedDevice; }

    public boolean isProxyHeadersTrusted() { return proxyHeadersTrusted; }
    public void setProxyHeadersTrusted(boolean proxyHeadersTrusted) { this.proxyHeadersTrusted = proxyHeadersTrusted; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }

    public List<SessionRiskFactor> getRiskFactors() { return riskFactors; }
    public void setRiskFactors(List<SessionRiskFactor> riskFactors) { this.riskFactors = riskFactors; }

    public boolean isRequiresStepUp() { return requiresStepUp; }
    public void setRequiresStepUp(boolean requiresStepUp) { this.requiresStepUp = requiresStepUp; }

    public boolean isMfaVerified() { return mfaVerified; }
    public void setMfaVerified(boolean mfaVerified) { this.mfaVerified = mfaVerified; }

    public Instant getLastVerifiedAt() { return lastVerifiedAt; }
    public void setLastVerifiedAt(Instant lastVerifiedAt) { this.lastVerifiedAt = lastVerifiedAt; }

    public Instant getStepUpExpiresAt() { return stepUpExpiresAt; }
    public void setStepUpExpiresAt(Instant stepUpExpiresAt) { this.stepUpExpiresAt = stepUpExpiresAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getLastActivityAt() { return lastActivityAt; }
    public void setLastActivityAt(Instant lastActivityAt) { this.lastActivityAt = lastActivityAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }

    public String getRevokedBy() { return revokedBy; }
    public void setRevokedBy(String revokedBy) { this.revokedBy = revokedBy; }

    public String getRevocationReason() { return revocationReason; }
    public void setRevocationReason(String revocationReason) { this.revocationReason = revocationReason; }
}
