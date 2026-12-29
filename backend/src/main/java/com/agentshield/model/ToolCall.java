package com.agentshield.model;

import com.agentshield.enums.Decision;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.enums.ToolCallStatus;
import com.agentshield.model.Interaction.PermissionCheckDetail;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.RiskFactorDetail;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Document(collection = "tool_calls")
public class ToolCall {

    @Id
    private String id;

    @Indexed
    private String sessionId;

    private String interactionId;

    @Indexed
    private String agentId;

    private String agentName;

    private String requestedByUser;

    @Indexed
    private String toolId;

    private String toolName;

    private Map<String, Object> arguments = new HashMap<>();

    private Permission requiredPermission;

    private boolean schemaValid;

    private String schemaValidationMessage;

    private PermissionCheckDetail permissionCheck;

    private List<ThreatIndicator> detectedThreats = new ArrayList<>();

    private List<ThreatCategory> threatCategories = new ArrayList<>();

    private List<PolicyConflict> policyConflicts = new ArrayList<>();

    private List<RiskFactorDetail> riskBreakdown = new ArrayList<>();

    private String llmClassificationSummary;

    private int riskScore;

    @Indexed
    private RiskLevel riskLevel = RiskLevel.LOW;

    @Indexed
    private Decision gatewayDecision;

    @Indexed
    private ToolCallStatus status = ToolCallStatus.PROPOSED;

    private String recommendedAction;

    private String explanation;

    private String source; // LLM_PROPOSED | DIRECT_GATEWAY | TESTING_LAB | APPROVAL_RESUME

    private String approvalRequestId;

    private String executionResultId;

    private boolean maliciousBlockPermanent;

    private long evaluationDurationMs;

    @Indexed
    private Instant createdAt;

    private Instant decidedAt;

    public ToolCall() {
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getInteractionId() { return interactionId; }
    public void setInteractionId(String interactionId) { this.interactionId = interactionId; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }
    public String getRequestedByUser() { return requestedByUser; }
    public void setRequestedByUser(String requestedByUser) { this.requestedByUser = requestedByUser; }
    public String getToolId() { return toolId; }
    public void setToolId(String toolId) { this.toolId = toolId; }
    public String getToolName() { return toolName; }
    public void setToolName(String toolName) { this.toolName = toolName; }
    public Map<String, Object> getArguments() { return arguments; }
    public void setArguments(Map<String, Object> arguments) { this.arguments = arguments; }
    public Permission getRequiredPermission() { return requiredPermission; }
    public void setRequiredPermission(Permission requiredPermission) { this.requiredPermission = requiredPermission; }
    public boolean isSchemaValid() { return schemaValid; }
    public void setSchemaValid(boolean schemaValid) { this.schemaValid = schemaValid; }
    public String getSchemaValidationMessage() { return schemaValidationMessage; }
    public void setSchemaValidationMessage(String schemaValidationMessage) { this.schemaValidationMessage = schemaValidationMessage; }
    public PermissionCheckDetail getPermissionCheck() { return permissionCheck; }
    public void setPermissionCheck(PermissionCheckDetail permissionCheck) { this.permissionCheck = permissionCheck; }
    public List<ThreatIndicator> getDetectedThreats() { return detectedThreats; }
    public void setDetectedThreats(List<ThreatIndicator> detectedThreats) { this.detectedThreats = detectedThreats; }
    public List<ThreatCategory> getThreatCategories() { return threatCategories; }
    public void setThreatCategories(List<ThreatCategory> threatCategories) { this.threatCategories = threatCategories; }
    public List<PolicyConflict> getPolicyConflicts() { return policyConflicts; }
    public void setPolicyConflicts(List<PolicyConflict> policyConflicts) { this.policyConflicts = policyConflicts; }
    public List<RiskFactorDetail> getRiskBreakdown() { return riskBreakdown; }
    public void setRiskBreakdown(List<RiskFactorDetail> riskBreakdown) { this.riskBreakdown = riskBreakdown; }
    public String getLlmClassificationSummary() { return llmClassificationSummary; }
    public void setLlmClassificationSummary(String llmClassificationSummary) { this.llmClassificationSummary = llmClassificationSummary; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }
    public Decision getGatewayDecision() { return gatewayDecision; }
    public void setGatewayDecision(Decision gatewayDecision) { this.gatewayDecision = gatewayDecision; }
    public ToolCallStatus getStatus() { return status; }
    public void setStatus(ToolCallStatus status) { this.status = status; }
    public String getRecommendedAction() { return recommendedAction; }
    public void setRecommendedAction(String recommendedAction) { this.recommendedAction = recommendedAction; }
    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getApprovalRequestId() { return approvalRequestId; }
    public void setApprovalRequestId(String approvalRequestId) { this.approvalRequestId = approvalRequestId; }
    public String getExecutionResultId() { return executionResultId; }
    public void setExecutionResultId(String executionResultId) { this.executionResultId = executionResultId; }
    public boolean isMaliciousBlockPermanent() { return maliciousBlockPermanent; }
    public void setMaliciousBlockPermanent(boolean maliciousBlockPermanent) { this.maliciousBlockPermanent = maliciousBlockPermanent; }
    public long getEvaluationDurationMs() { return evaluationDurationMs; }
    public void setEvaluationDurationMs(long evaluationDurationMs) { this.evaluationDurationMs = evaluationDurationMs; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getDecidedAt() { return decidedAt; }
    public void setDecidedAt(Instant decidedAt) { this.decidedAt = decidedAt; }
}
