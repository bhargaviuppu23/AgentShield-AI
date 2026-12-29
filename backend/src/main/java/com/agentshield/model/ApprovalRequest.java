package com.agentshield.model;

import com.agentshield.enums.ApprovalStatus;
import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Document(collection = "approval_requests")
public class ApprovalRequest {

    @Id
    private String id;

    @Indexed
    private String toolCallId;

    @Indexed
    private String sessionId;

    @Indexed
    private String agentId;

    private String agentName;

    private String toolId;

    private String toolName;

    private Map<String, Object> arguments = new HashMap<>();

    private String userInstruction;

    private String requestedByUser;

    private int riskScore;

    private RiskLevel riskLevel;

    private String reason;

    private boolean maliciousBlock;

    @Indexed
    private ApprovalStatus status = ApprovalStatus.PENDING;

    private String decidedBy;

    private String decisionNote;

    private String executionResultId;

    @Indexed
    private Instant createdAt;

    private Instant expiresAt;

    private Instant decidedAt;

    private List<AuditEntry> auditHistory = new ArrayList<>();

    public static class AuditEntry {
        private String action; // CREATED | PERMISSION_REVALIDATED | POLICY_REVALIDATED | LOCKED_FOR_EXECUTION | APPROVED | EXECUTED | EXECUTION_FAILED | REJECTED | EXPIRED | DENIED_DUPLICATE | DENIED_MALICIOUS
        private String actor;
        private String note;
        private Instant timestamp;

        public AuditEntry() {}

        public AuditEntry(String action, String actor, String note) {
            this.action = action;
            this.actor = actor;
            this.note = note;
            this.timestamp = Instant.now();
        }

        public String getAction() { return action; }
        public void setAction(String action) { this.action = action; }
        public String getActor() { return actor; }
        public void setActor(String actor) { this.actor = actor; }
        public String getNote() { return note; }
        public void setNote(String note) { this.note = note; }
        public Instant getTimestamp() { return timestamp; }
        public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
    }

    public ApprovalRequest() {
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getToolCallId() { return toolCallId; }
    public void setToolCallId(String toolCallId) { this.toolCallId = toolCallId; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getToolId() { return toolId; }
    public void setToolId(String toolId) { this.toolId = toolId; }
    public String getToolName() { return toolName; }
    public void setToolName(String toolName) { this.toolName = toolName; }
    public Map<String, Object> getArguments() { return arguments; }
    public void setArguments(Map<String, Object> arguments) { this.arguments = arguments; }
    public String getUserInstruction() { return userInstruction; }
    public void setUserInstruction(String userInstruction) { this.userInstruction = userInstruction; }
    public String getRequestedByUser() { return requestedByUser; }
    public void setRequestedByUser(String requestedByUser) { this.requestedByUser = requestedByUser; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }
    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
    public boolean isMaliciousBlock() { return maliciousBlock; }
    public void setMaliciousBlock(boolean maliciousBlock) { this.maliciousBlock = maliciousBlock; }
    public ApprovalStatus getStatus() { return status; }
    public void setStatus(ApprovalStatus status) { this.status = status; }
    public String getDecidedBy() { return decidedBy; }
    public void setDecidedBy(String decidedBy) { this.decidedBy = decidedBy; }
    public String getDecisionNote() { return decisionNote; }
    public void setDecisionNote(String decisionNote) { this.decisionNote = decisionNote; }
    public String getExecutionResultId() { return executionResultId; }
    public void setExecutionResultId(String executionResultId) { this.executionResultId = executionResultId; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public Instant getDecidedAt() { return decidedAt; }
    public void setDecidedAt(Instant decidedAt) { this.decidedAt = decidedAt; }
    public List<AuditEntry> getAuditHistory() { return auditHistory; }
    public void setAuditHistory(List<AuditEntry> auditHistory) { this.auditHistory = auditHistory; }
}
