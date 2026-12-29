package com.agentshield.model;

import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "agent_sessions")
public class AgentSession {

    @Id
    private String id;

    @Indexed
    private String userId;

    private String userEmail;

    @Indexed
    private String agentId;

    private String agentName;

    private String provider;

    private String model;

    private boolean llmPowered;

    private String userInstruction;

    private String sourceContext;

    private String finalResponse;

    private String status; // COMPLETED | PARTIAL_BLOCKED | PENDING_APPROVAL | BLOCKED | LLM_UNAVAILABLE | ERROR

    private int maxRiskScore;

    private RiskLevel maxRiskLevel = RiskLevel.LOW;

    private List<String> toolCallIds = new ArrayList<>();

    private List<String> securityNotes = new ArrayList<>();

    private boolean taintedByUntrustedContent;

    private List<String> untrustedSources = new ArrayList<>();

    private int turnCount;

    private long durationMs;

    @Indexed
    private Instant createdAt;

    private Instant completedAt;

    public AgentSession() {
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
    public String getUserEmail() { return userEmail; }
    public void setUserEmail(String userEmail) { this.userEmail = userEmail; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }
    public String getModel() { return model; }
    public void setModel(String model) { this.model = model; }
    public boolean isLlmPowered() { return llmPowered; }
    public void setLlmPowered(boolean llmPowered) { this.llmPowered = llmPowered; }
    public String getUserInstruction() { return userInstruction; }
    public void setUserInstruction(String userInstruction) { this.userInstruction = userInstruction; }
    public String getSourceContext() { return sourceContext; }
    public void setSourceContext(String sourceContext) { this.sourceContext = sourceContext; }
    public String getFinalResponse() { return finalResponse; }
    public void setFinalResponse(String finalResponse) { this.finalResponse = finalResponse; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public int getMaxRiskScore() { return maxRiskScore; }
    public void setMaxRiskScore(int maxRiskScore) { this.maxRiskScore = maxRiskScore; }
    public RiskLevel getMaxRiskLevel() { return maxRiskLevel; }
    public void setMaxRiskLevel(RiskLevel maxRiskLevel) { this.maxRiskLevel = maxRiskLevel; }
    public List<String> getToolCallIds() { return toolCallIds; }
    public void setToolCallIds(List<String> toolCallIds) { this.toolCallIds = toolCallIds; }
    public List<String> getSecurityNotes() { return securityNotes; }
    public void setSecurityNotes(List<String> securityNotes) { this.securityNotes = securityNotes; }
    public boolean isTaintedByUntrustedContent() { return taintedByUntrustedContent; }
    public void setTaintedByUntrustedContent(boolean taintedByUntrustedContent) { this.taintedByUntrustedContent = taintedByUntrustedContent; }
    public List<String> getUntrustedSources() { return untrustedSources; }
    public void setUntrustedSources(List<String> untrustedSources) { this.untrustedSources = untrustedSources; }
    public int getTurnCount() { return turnCount; }
    public void setTurnCount(int turnCount) { this.turnCount = turnCount; }
    public long getDurationMs() { return durationMs; }
    public void setDurationMs(long durationMs) { this.durationMs = durationMs; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }
}
