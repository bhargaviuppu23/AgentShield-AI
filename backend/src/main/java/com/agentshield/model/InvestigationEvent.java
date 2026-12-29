package com.agentshield.model;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Document(collection = "investigation_events")
public class InvestigationEvent {

    @Id
    private String id;

    @Indexed
    private String traceId; // sessionId or interactionId

    private String sessionId;

    private String interactionId;

    private String toolCallId;

    @Indexed
    private String agentId;

    private String agentName;

    private String stage; // USER_INPUT | LLM_CALL | TOOL_PROPOSED | TOOL_INTERCEPTED | INJECTION_DETECTED | PERMISSION_CHECK | RISK_CALCULATED | GATEWAY_DECISION | TOOL_EXECUTED | TOOL_BLOCKED | APPROVAL_CREATED | APPROVAL_RESOLVED | ALERT_CREATED | BEHAVIOUR_ANOMALY | DOC_ACCESSED

    private int sequence;

    private String title;

    private String detail;

    @Indexed
    private RiskLevel severity = RiskLevel.LOW;

    private Decision decision;

    private String threatCategory;

    private Map<String, Object> metadata = new HashMap<>();

    @Indexed
    private Instant timestamp;

    public InvestigationEvent() {
        this.timestamp = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getTraceId() { return traceId; }
    public void setTraceId(String traceId) { this.traceId = traceId; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getInteractionId() { return interactionId; }
    public void setInteractionId(String interactionId) { this.interactionId = interactionId; }
    public String getToolCallId() { return toolCallId; }
    public void setToolCallId(String toolCallId) { this.toolCallId = toolCallId; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getStage() { return stage; }
    public void setStage(String stage) { this.stage = stage; }
    public int getSequence() { return sequence; }
    public void setSequence(int sequence) { this.sequence = sequence; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public RiskLevel getSeverity() { return severity; }
    public void setSeverity(RiskLevel severity) { this.severity = severity; }
    public Decision getDecision() { return decision; }
    public void setDecision(Decision decision) { this.decision = decision; }
    public String getThreatCategory() { return threatCategory; }
    public void setThreatCategory(String threatCategory) { this.threatCategory = threatCategory; }
    public Map<String, Object> getMetadata() { return metadata; }
    public void setMetadata(Map<String, Object> metadata) { this.metadata = metadata; }
    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
