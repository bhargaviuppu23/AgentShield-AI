package com.agentshield.model;

import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Document(collection = "session_security_events")
public class SessionSecurityEvent {

    @Id
    private String id;

    @Indexed
    private String userId;

    @Indexed
    private String userEmail;

    @Indexed
    private String sessionId;

    @Indexed
    private String eventType; // LOGIN_SUCCESS, LOGIN_FAILED, LOGIN_SUSPICIOUS, STEP_UP_REQUIRED, STEP_UP_PASSED, STEP_UP_FAILED, FRESH_AUTH_PASSED, FRESH_AUTH_FAILED, SESSION_REVOKED, ALL_SESSIONS_REVOKED, HIGH_RISK_ACTION_BLOCKED, UNUSUAL_DOC_ACCESS, UNUSUAL_TOOL_PATTERN, MFA_ENROLLED, MFA_DISABLED

    private RiskLevel severity = RiskLevel.LOW;
    private int riskScore;
    private String ipAddress;
    private String deviceLabel;
    private String locationHint;
    private String summary;
    private String actor;
    private Map<String, Object> metadata = new HashMap<>();

    @Indexed
    private Instant timestamp;

    public SessionSecurityEvent() {
        this.timestamp = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }

    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public RiskLevel getSeverity() { return severity; }
    public void setSeverity(RiskLevel severity) { this.severity = severity; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getDeviceLabel() { return deviceLabel; }
    public void setDeviceLabel(String deviceLabel) { this.deviceLabel = deviceLabel; }

    public String getLocationHint() { return locationHint; }
    public void setLocationHint(String locationHint) { this.locationHint = locationHint; }

    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }

    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }

    public Map<String, Object> getMetadata() { return metadata; }
    public void setMetadata(Map<String, Object> metadata) { this.metadata = metadata; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
