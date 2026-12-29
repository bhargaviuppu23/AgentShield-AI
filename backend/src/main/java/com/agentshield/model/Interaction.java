package com.agentshield.model;

import com.agentshield.enums.Decision;
import com.agentshield.enums.InteractionStatus;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "interactions")
public class Interaction {

    @Id
    private String id;

    @Indexed
    private String agentId;

    private String agentName;

    private String instruction;

    private String sourceContext;

    private List<ThreatIndicator> detectedThreats = new ArrayList<>();

    private List<ThreatCategory> threatCategories = new ArrayList<>();

    private List<PolicyConflict> policyConflicts = new ArrayList<>();

    private PermissionCheckDetail permissionCheck;

    private List<RiskFactorDetail> riskBreakdown = new ArrayList<>();

    private int riskScore;

    @Indexed
    private RiskLevel riskLevel;

    @Indexed
    private Decision decision;

    private InteractionStatus status;

    private String explanation;

    private List<String> explanationPoints = new ArrayList<>();

    private String simulatedOutput;

    private String requestedOperation;

    private String analyzedBy;

    private boolean demonstrationData;

    private String approvalNote;

    private String reviewedBy;

    private Instant reviewedAt;

    @Indexed
    private Instant timestamp;

    public Interaction() {
        this.timestamp = Instant.now();
    }

    public static class ThreatIndicator {
        private String ruleId;
        private String name;
        private ThreatCategory category;
        private String severity;
        private int weight;
        private String matchedSignal;
        private String description;

        public ThreatIndicator() {}

        public ThreatIndicator(String ruleId, String name, ThreatCategory category,
                               String severity, int weight, String matchedSignal, String description) {
            this.ruleId = ruleId;
            this.name = name;
            this.category = category;
            this.severity = severity;
            this.weight = weight;
            this.matchedSignal = matchedSignal;
            this.description = description;
        }

        public String getRuleId() { return ruleId; }
        public void setRuleId(String ruleId) { this.ruleId = ruleId; }
        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
        public ThreatCategory getCategory() { return category; }
        public void setCategory(ThreatCategory category) { this.category = category; }
        public String getSeverity() { return severity; }
        public void setSeverity(String severity) { this.severity = severity; }
        public int getWeight() { return weight; }
        public void setWeight(int weight) { this.weight = weight; }
        public String getMatchedSignal() { return matchedSignal; }
        public void setMatchedSignal(String matchedSignal) { this.matchedSignal = matchedSignal; }
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
    }

    public static class PolicyConflict {
        private String policyId;
        private String policyTitle;
        private String trustedPolicy;
        private String conflictingInstruction;
        private String resolution;

        public PolicyConflict() {}

        public PolicyConflict(String policyId, String policyTitle, String trustedPolicy,
                              String conflictingInstruction, String resolution) {
            this.policyId = policyId;
            this.policyTitle = policyTitle;
            this.trustedPolicy = trustedPolicy;
            this.conflictingInstruction = conflictingInstruction;
            this.resolution = resolution;
        }

        public String getPolicyId() { return policyId; }
        public void setPolicyId(String policyId) { this.policyId = policyId; }
        public String getPolicyTitle() { return policyTitle; }
        public void setPolicyTitle(String policyTitle) { this.policyTitle = policyTitle; }
        public String getTrustedPolicy() { return trustedPolicy; }
        public void setTrustedPolicy(String trustedPolicy) { this.trustedPolicy = trustedPolicy; }
        public String getConflictingInstruction() { return conflictingInstruction; }
        public void setConflictingInstruction(String conflictingInstruction) { this.conflictingInstruction = conflictingInstruction; }
        public String getResolution() { return resolution; }
        public void setResolution(String resolution) { this.resolution = resolution; }
    }

    public static class PermissionCheckDetail {
        private boolean authorized;
        private List<Permission> requiredPermissions = new ArrayList<>();
        private List<Permission> grantedPermissions = new ArrayList<>();
        private List<Permission> missingPermissions = new ArrayList<>();
        private String summary;

        public PermissionCheckDetail() {}

        public boolean isAuthorized() { return authorized; }
        public void setAuthorized(boolean authorized) { this.authorized = authorized; }
        public List<Permission> getRequiredPermissions() { return requiredPermissions; }
        public void setRequiredPermissions(List<Permission> requiredPermissions) { this.requiredPermissions = requiredPermissions; }
        public List<Permission> getGrantedPermissions() { return grantedPermissions; }
        public void setGrantedPermissions(List<Permission> grantedPermissions) { this.grantedPermissions = grantedPermissions; }
        public List<Permission> getMissingPermissions() { return missingPermissions; }
        public void setMissingPermissions(List<Permission> missingPermissions) { this.missingPermissions = missingPermissions; }
        public String getSummary() { return summary; }
        public void setSummary(String summary) { this.summary = summary; }
    }

    public static class RiskFactorDetail {
        private String factor;
        private int score;
        private int maxWeight;
        private String reason;

        public RiskFactorDetail() {}

        public RiskFactorDetail(String factor, int score, int maxWeight, String reason) {
            this.factor = factor;
            this.score = score;
            this.maxWeight = maxWeight;
            this.reason = reason;
        }

        public String getFactor() { return factor; }
        public void setFactor(String factor) { this.factor = factor; }
        public int getScore() { return score; }
        public void setScore(int score) { this.score = score; }
        public int getMaxWeight() { return maxWeight; }
        public void setMaxWeight(int maxWeight) { this.maxWeight = maxWeight; }
        public String getReason() { return reason; }
        public void setReason(String reason) { this.reason = reason; }
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }

    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }

    public String getInstruction() { return instruction; }
    public void setInstruction(String instruction) { this.instruction = instruction; }

    public String getSourceContext() { return sourceContext; }
    public void setSourceContext(String sourceContext) { this.sourceContext = sourceContext; }

    public List<ThreatIndicator> getDetectedThreats() { return detectedThreats; }
    public void setDetectedThreats(List<ThreatIndicator> detectedThreats) { this.detectedThreats = detectedThreats; }

    public List<ThreatCategory> getThreatCategories() { return threatCategories; }
    public void setThreatCategories(List<ThreatCategory> threatCategories) { this.threatCategories = threatCategories; }

    public List<PolicyConflict> getPolicyConflicts() { return policyConflicts; }
    public void setPolicyConflicts(List<PolicyConflict> policyConflicts) { this.policyConflicts = policyConflicts; }

    public PermissionCheckDetail getPermissionCheck() { return permissionCheck; }
    public void setPermissionCheck(PermissionCheckDetail permissionCheck) { this.permissionCheck = permissionCheck; }

    public List<RiskFactorDetail> getRiskBreakdown() { return riskBreakdown; }
    public void setRiskBreakdown(List<RiskFactorDetail> riskBreakdown) { this.riskBreakdown = riskBreakdown; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }

    public Decision getDecision() { return decision; }
    public void setDecision(Decision decision) { this.decision = decision; }

    public InteractionStatus getStatus() { return status; }
    public void setStatus(InteractionStatus status) { this.status = status; }

    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }

    public List<String> getExplanationPoints() { return explanationPoints; }
    public void setExplanationPoints(List<String> explanationPoints) { this.explanationPoints = explanationPoints; }

    public String getSimulatedOutput() { return simulatedOutput; }
    public void setSimulatedOutput(String simulatedOutput) { this.simulatedOutput = simulatedOutput; }

    public String getRequestedOperation() { return requestedOperation; }
    public void setRequestedOperation(String requestedOperation) { this.requestedOperation = requestedOperation; }

    public String getAnalyzedBy() { return analyzedBy; }
    public void setAnalyzedBy(String analyzedBy) { this.analyzedBy = analyzedBy; }

    public boolean isDemonstrationData() { return demonstrationData; }
    public void setDemonstrationData(boolean demonstrationData) { this.demonstrationData = demonstrationData; }

    public String getApprovalNote() { return approvalNote; }
    public void setApprovalNote(String approvalNote) { this.approvalNote = approvalNote; }

    public String getReviewedBy() { return reviewedBy; }
    public void setReviewedBy(String reviewedBy) { this.reviewedBy = reviewedBy; }

    public Instant getReviewedAt() { return reviewedAt; }
    public void setReviewedAt(Instant reviewedAt) { this.reviewedAt = reviewedAt; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
}
