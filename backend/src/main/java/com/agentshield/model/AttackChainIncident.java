package com.agentshield.model;

import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "attack_incidents")
public class AttackChainIncident {

    @Id
    private String id;

    @Indexed
    private String chainType; // INDIRECT_INJECTION_CHAIN | ESCALATION_PROBE_CHAIN | CREDENTIAL_EXFIL_CHAIN

    private String title;

    private String description;

    @Indexed
    private String agentId;

    private String agentName;

    @Indexed
    private String sessionId;

    @Indexed
    private RiskLevel severity = RiskLevel.HIGH;

    private List<String> matchedStages = new ArrayList<>();

    private String evidence;

    private boolean resolved;

    private String resolvedBy;

    private Instant resolvedAt;

    @Indexed
    private Instant detectedAt;

    public AttackChainIncident() {
        this.detectedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getChainType() { return chainType; }
    public void setChainType(String chainType) { this.chainType = chainType; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public RiskLevel getSeverity() { return severity; }
    public void setSeverity(RiskLevel severity) { this.severity = severity; }
    public List<String> getMatchedStages() { return matchedStages; }
    public void setMatchedStages(List<String> matchedStages) { this.matchedStages = matchedStages; }
    public String getEvidence() { return evidence; }
    public void setEvidence(String evidence) { this.evidence = evidence; }
    public boolean isResolved() { return resolved; }
    public void setResolved(boolean resolved) { this.resolved = resolved; }
    public String getResolvedBy() { return resolvedBy; }
    public void setResolvedBy(String resolvedBy) { this.resolvedBy = resolvedBy; }
    public Instant getResolvedAt() { return resolvedAt; }
    public void setResolvedAt(Instant resolvedAt) { this.resolvedAt = resolvedAt; }
    public Instant getDetectedAt() { return detectedAt; }
    public void setDetectedAt(Instant detectedAt) { this.detectedAt = detectedAt; }
}
