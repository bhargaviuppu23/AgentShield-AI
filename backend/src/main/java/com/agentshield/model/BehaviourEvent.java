package com.agentshield.model;

import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Document(collection = "behaviour_events")
public class BehaviourEvent {

    @Id
    private String id;

    @Indexed
    private String agentId;

    private String agentName;

    @Indexed
    private String anomalyType; // REPEATED_BLOCKED | REPEATED_PERMISSION_VIOLATION | UNUSUAL_TOOL_USAGE | SENSITIVE_DATA_SPIKE | SUSPICIOUS_BURST | UNEXPECTED_TOOL_PATTERN

    private String title;

    private String description;

    private String evidence;

    private String detectionMethod; // RULE_BASED | STATISTICAL_ZSCORE | FREQUENCY_THRESHOLD

    @Indexed
    private RiskLevel severity;

    private boolean acknowledged;

    private Map<String, Object> metrics = new HashMap<>();

    @Indexed
    private Instant detectedAt;

    public BehaviourEvent() {
        this.detectedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getAnomalyType() { return anomalyType; }
    public void setAnomalyType(String anomalyType) { this.anomalyType = anomalyType; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getEvidence() { return evidence; }
    public void setEvidence(String evidence) { this.evidence = evidence; }
    public String getDetectionMethod() { return detectionMethod; }
    public void setDetectionMethod(String detectionMethod) { this.detectionMethod = detectionMethod; }
    public RiskLevel getSeverity() { return severity; }
    public void setSeverity(RiskLevel severity) { this.severity = severity; }
    public boolean isAcknowledged() { return acknowledged; }
    public void setAcknowledged(boolean acknowledged) { this.acknowledged = acknowledged; }
    public Map<String, Object> getMetrics() { return metrics; }
    public void setMetrics(Map<String, Object> metrics) { this.metrics = metrics; }
    public Instant getDetectedAt() { return detectedAt; }
    public void setDetectedAt(Instant detectedAt) { this.detectedAt = detectedAt; }
}
