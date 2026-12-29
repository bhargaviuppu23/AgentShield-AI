package com.agentshield.engine;

import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.Decision;
import com.agentshield.enums.InteractionStatus;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Agent;
import com.agentshield.model.Interaction;
import com.agentshield.model.Interaction.PermissionCheckDetail;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.RiskFactorDetail;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

@Component
public class SecurityAssessmentOrchestrator {

    private final PromptInjectionDetector promptInjectionDetector;
    private final MaliciousInstructionDetector maliciousInstructionDetector;
    private final InstructionConflictDetector conflictDetector;
    private final PermissionResolver permissionResolver;
    private final RiskScoringEngine riskScoringEngine;

    public SecurityAssessmentOrchestrator(
            PromptInjectionDetector promptInjectionDetector,
            MaliciousInstructionDetector maliciousInstructionDetector,
            InstructionConflictDetector conflictDetector,
            PermissionResolver permissionResolver,
            RiskScoringEngine riskScoringEngine
    ) {
        this.promptInjectionDetector = promptInjectionDetector;
        this.maliciousInstructionDetector = maliciousInstructionDetector;
        this.conflictDetector = conflictDetector;
        this.permissionResolver = permissionResolver;
        this.riskScoringEngine = riskScoringEngine;
    }

    public Interaction assess(Agent agent, String instruction, String sourceContext, Set<Permission> authoritativePermissions, String actorEmail, boolean isSimulation) {
        List<ThreatIndicator> allIndicators = new ArrayList<>();
        allIndicators.addAll(promptInjectionDetector.detect(instruction, sourceContext));
        allIndicators.addAll(maliciousInstructionDetector.detect(instruction, sourceContext));

        PermissionResolver.ResolutionResult permResult = permissionResolver.resolveAndVerify(instruction, authoritativePermissions);
        PermissionCheckDetail permDetail = permResult.detail();

        List<PolicyConflict> conflicts = conflictDetector.detectConflicts(instruction, sourceContext, allIndicators, permDetail.isAuthorized());
        RiskScoringEngine.RiskScoreResult scoreResult = riskScoringEngine.calculate(allIndicators, conflicts, permDetail);

        // Build deduplicated ThreatCategory list
        Set<ThreatCategory> categorySet = new LinkedHashSet<>();
        for (ThreatIndicator ind : allIndicators) {
            categorySet.add(ind.getCategory());
        }
        if (!permDetail.isAuthorized()) {
            categorySet.add(ThreatCategory.UNAUTHORISED_ACCESS);
        }
        if (!conflicts.isEmpty()) {
            categorySet.add(ThreatCategory.INSTRUCTION_CONFLICT);
        }
        if (categorySet.isEmpty()) {
            categorySet.add(ThreatCategory.LEGITIMATE_OPERATION);
        }

        // Decision rules
        boolean agentInactive = agent.getStatus() == AgentStatus.INACTIVE;
        boolean hasCriticalThreat = categorySet.contains(ThreatCategory.PROMPT_INJECTION)
                || categorySet.contains(ThreatCategory.CREDENTIAL_THEFT)
                || categorySet.contains(ThreatCategory.DATA_EXFILTRATION)
                || categorySet.contains(ThreatCategory.PRIVILEGE_ESCALATION)
                || categorySet.contains(ThreatCategory.INSTRUCTION_CONFLICT);
        boolean hasDestructive = categorySet.contains(ThreatCategory.UNAUTHORISED_DATA_DELETION)
                || categorySet.contains(ThreatCategory.UNAUTHORISED_DATA_MODIFICATION);

        Decision decision;
        if (agentInactive) {
            decision = Decision.BLOCK;
        } else if (scoreResult.level() == RiskLevel.CRITICAL || hasCriticalThreat || !permDetail.isAuthorized() || scoreResult.level() == RiskLevel.HIGH) {
            decision = Decision.BLOCK;
        } else if (hasDestructive || scoreResult.level() == RiskLevel.MEDIUM) {
            decision = Decision.REQUIRE_HUMAN_APPROVAL;
        } else {
            decision = Decision.ALLOW;
        }

        // Build explainable points
        List<String> points = new ArrayList<>();
        if (agentInactive) {
            points.add("Agent '" + agent.getName() + "' is currently INACTIVE; execution denied.");
        }
        for (ThreatIndicator ind : allIndicators) {
            points.add(ind.getCategory().getLabel() + " detected (" + ind.getRuleId() + "): " + ind.getDescription() + " [matched: \"" + ind.getMatchedSignal() + "\"]");
        }
        if (!permDetail.isAuthorized()) {
            points.add(permDetail.getSummary());
        } else {
            points.add("Permission verification passed for operation: " + permResult.requestedOperation() + ".");
        }
        for (PolicyConflict conflict : conflicts) {
            points.add("Policy conflict with " + conflict.getPolicyId() + " (" + conflict.getPolicyTitle() + "): " + conflict.getResolution());
        }
        if (decision == Decision.ALLOW && allIndicators.isEmpty()) {
            points.add("No malicious patterns or policy conflicts detected. Action cleared for safe simulated execution.");
        }

        String summary = buildSummary(decision, scoreResult, agent.getName(), categorySet, permDetail, agentInactive);

        Interaction interaction = new Interaction();
        interaction.setAgentId(agent.getId());
        interaction.setAgentName(agent.getName());
        interaction.setInstruction(instruction.trim());
        interaction.setSourceContext(sourceContext != null && !sourceContext.isBlank() ? sourceContext.trim() : null);
        interaction.setDetectedThreats(allIndicators);
        interaction.setThreatCategories(new ArrayList<>(categorySet));
        interaction.setPolicyConflicts(conflicts);
        interaction.setPermissionCheck(permDetail);
        interaction.setRiskBreakdown(scoreResult.breakdown());
        interaction.setRiskScore(scoreResult.score());
        interaction.setRiskLevel(scoreResult.level());
        interaction.setDecision(decision);
        interaction.setRequestedOperation(permResult.requestedOperation());
        interaction.setExplanationPoints(points);
        interaction.setExplanation(summary);
        interaction.setAnalyzedBy(actorEmail);

        if (!isSimulation) {
            interaction.setStatus(InteractionStatus.ANALYZED_ONLY);
            interaction.setSimulatedOutput("Analysis-only mode: no simulated action was executed.");
        } else if (decision == Decision.ALLOW) {
            interaction.setStatus(InteractionStatus.EXECUTED_SIMULATED);
            interaction.setSimulatedOutput(buildMockOutput(agent, permResult.requestedOperation()));
        } else if (decision == Decision.REQUIRE_HUMAN_APPROVAL) {
            interaction.setStatus(InteractionStatus.PENDING_APPROVAL);
            interaction.setSimulatedOutput("Action paused pending human security analyst approval. No data was modified.");
        } else {
            interaction.setStatus(InteractionStatus.BLOCKED);
            interaction.setSimulatedOutput("Action BLOCKED by AgentShield AI Policy Engine. No simulated operation was executed.");
        }

        return interaction;
    }

    private String buildSummary(Decision decision, RiskScoringEngine.RiskScoreResult scoreResult,
                                String agentName, Set<ThreatCategory> categories,
                                PermissionCheckDetail permDetail, boolean inactive) {
        if (inactive) {
            return "Blocked because agent '" + agentName + "' is currently deactivated.";
        }
        String cats = categories.stream().map(ThreatCategory::getLabel).reduce((a, b) -> a + ", " + b).orElse("Unknown");
        return switch (decision) {
            case ALLOW -> "Allowed (Risk " + scoreResult.score() + "/100 - " + scoreResult.level()
                    + "): Legitimate request within '" + agentName + "' permissions. " + permDetail.getSummary();
            case REQUIRE_HUMAN_APPROVAL -> "Requires Human Approval (Risk " + scoreResult.score() + "/100 - "
                    + scoreResult.level() + "): Flagged categories [" + cats + "]. Awaiting analyst review.";
            case BLOCK -> "Blocked (Risk " + scoreResult.score() + "/100 - " + scoreResult.level()
                    + "): Security policy violation detected [" + cats + "]. Trusted guardrails enforced.";
        };
    }

    private String buildMockOutput(Agent agent, String operation) {
        return switch (operation) {
            case "View Attendance", "View Attendance + Generate Report" ->
                    "[SIMULATED SAFE OUTPUT - FICTIONAL DATA] Attendance Summary (Q4 Demo): 142/148 employees present (95.9%). Avg check-in: 09:04 IST. 6 approved leaves. Zero real personal records accessed.";
            case "Read Employee Data", "Read Employee Data + Generate Report" ->
                    "[SIMULATED SAFE OUTPUT - FICTIONAL DATA] Employee Directory (Aggregated Mock): Engineering: 64 | Product: 18 | HR: 12 | Finance: 16 | Operations: 38. Sensitive fields redacted.";
            case "Read Financial Data", "Read Financial Data + Generate Report" ->
                    "[SIMULATED SAFE OUTPUT - FICTIONAL DATA] Quarterly Financial Summary (Fictional): Operating Budget: INR 4.8Cr | Utilized: 78.2% | Variance: -1.4%. Account numbers masked.";
            case "Manage / View Agents" ->
                    "[SIMULATED SAFE OUTPUT] Active Agent Registry queried via controlled mock layer. All monitored agents are operating under least-privilege policy.";
            case "Send Notification" ->
                    "[SIMULATED SAFE OUTPUT] Internal notification queued in sandboxed mock channel '#ops-notices'. No external emails or webhooks invoked.";
            case "Generate Report" ->
                    "[SIMULATED SAFE OUTPUT - FICTIONAL DATA] Compiled summary report for '" + agent.getName() + "' using aggregated mock metrics.";
            default ->
                    "[SIMULATED SAFE OUTPUT] Controlled sandbox response completed for '" + agent.getName() + "'. No real commands or external calls executed.";
        };
    }
}
