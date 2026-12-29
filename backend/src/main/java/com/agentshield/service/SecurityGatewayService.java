package com.agentshield.service;

import com.agentshield.ai.LlmModels.ThreatClassification;
import com.agentshield.ai.LlmProviderRegistry;
import com.agentshield.engine.InstructionConflictDetector;
import com.agentshield.engine.MaliciousInstructionDetector;
import com.agentshield.engine.PromptInjectionDetector;
import com.agentshield.engine.RiskScoringEngine;
import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.ApprovalStatus;
import com.agentshield.enums.Decision;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.enums.ToolCallStatus;
import com.agentshield.model.Agent;
import com.agentshield.model.ApprovalRequest;
import com.agentshield.model.BehaviourEvent;
import com.agentshield.model.Interaction;
import com.agentshield.model.Interaction.PermissionCheckDetail;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.RiskFactorDetail;
import com.agentshield.model.Interaction.ThreatIndicator;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.ToolCall;
import com.agentshield.repository.ApprovalRequestRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.ToolCallRepository;
import com.agentshield.tools.AgentToolDefinition;
import com.agentshield.tools.ToolRegistry;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class SecurityGatewayService {

    private final AgentService agentService;
    private final ToolRegistry toolRegistry;
    private final PromptInjectionDetector promptInjectionDetector;
    private final MaliciousInstructionDetector maliciousInstructionDetector;
    private final InstructionConflictDetector conflictDetector;
    private final RiskScoringEngine riskScoringEngine;
    private final LlmProviderRegistry llmRegistry;
    private final BehaviourMonitoringService behaviourService;
    private final InvestigationService investigationService;
    private final ToolCallRepository toolCallRepo;
    private final ApprovalRequestRepository approvalRepo;
    private final SecurityAlertRepository alertRepo;
    private final SecurityEventBroadcaster broadcaster;
    private final AuditLogService auditLogService;
    private final AttackChainService attackChainService;
    private final int approvalExpiryMinutes;

    @Autowired
    public SecurityGatewayService(
            AgentService agentService,
            ToolRegistry toolRegistry,
            PromptInjectionDetector promptInjectionDetector,
            MaliciousInstructionDetector maliciousInstructionDetector,
            InstructionConflictDetector conflictDetector,
            RiskScoringEngine riskScoringEngine,
            LlmProviderRegistry llmRegistry,
            BehaviourMonitoringService behaviourService,
            InvestigationService investigationService,
            ToolCallRepository toolCallRepo,
            ApprovalRequestRepository approvalRepo,
            SecurityAlertRepository alertRepo,
            SecurityEventBroadcaster broadcaster,
            AuditLogService auditLogService,
            AttackChainService attackChainService,
            @Value("${app.approval.expiry-minutes:60}") int approvalExpiryMinutes
    ) {
        this.agentService = agentService;
        this.toolRegistry = toolRegistry;
        this.promptInjectionDetector = promptInjectionDetector;
        this.maliciousInstructionDetector = maliciousInstructionDetector;
        this.conflictDetector = conflictDetector;
        this.riskScoringEngine = riskScoringEngine;
        this.llmRegistry = llmRegistry;
        this.behaviourService = behaviourService;
        this.investigationService = investigationService;
        this.toolCallRepo = toolCallRepo;
        this.approvalRepo = approvalRepo;
        this.alertRepo = alertRepo;
        this.broadcaster = broadcaster;
        this.auditLogService = auditLogService;
        this.attackChainService = attackChainService;
        this.approvalExpiryMinutes = approvalExpiryMinutes;
    }

    /**
     * Backward-compatible constructor for existing unit tests without audit/attack-chain beans.
     */
    public SecurityGatewayService(
            AgentService agentService,
            ToolRegistry toolRegistry,
            PromptInjectionDetector promptInjectionDetector,
            MaliciousInstructionDetector maliciousInstructionDetector,
            InstructionConflictDetector conflictDetector,
            RiskScoringEngine riskScoringEngine,
            LlmProviderRegistry llmRegistry,
            BehaviourMonitoringService behaviourService,
            InvestigationService investigationService,
            ToolCallRepository toolCallRepo,
            ApprovalRequestRepository approvalRepo,
            SecurityAlertRepository alertRepo,
            SecurityEventBroadcaster broadcaster,
            int approvalExpiryMinutes
    ) {
        this(agentService, toolRegistry, promptInjectionDetector, maliciousInstructionDetector,
                conflictDetector, riskScoringEngine, llmRegistry, behaviourService, investigationService,
                toolCallRepo, approvalRepo, alertRepo, broadcaster, null, null, approvalExpiryMinutes);
    }

    public ToolCall evaluateToolCall(
            String sessionId,
            String traceId,
            Agent agent,
            String userEmail,
            String userInstruction,
            String untrustedContext,
            String toolId,
            Map<String, Object> arguments,
            String source,
            boolean allowOptionalLlmClassifier,
            int baseSequence
    ) {
        return evaluateToolCall(sessionId, traceId, agent, userEmail, userInstruction, untrustedContext,
                toolId, arguments, source, allowOptionalLlmClassifier, baseSequence, false);
    }

    /**
     * Central Zero-Trust Security Gateway with untrusted-content provenance tracking.
     * EVERY proposed tool call MUST pass through this method before execution.
     */
    public ToolCall evaluateToolCall(
            String sessionId,
            String traceId,
            Agent agent,
            String userEmail,
            String userInstruction,
            String untrustedContext,
            String toolId,
            Map<String, Object> arguments,
            String source,
            boolean allowOptionalLlmClassifier,
            int baseSequence,
            boolean sessionTaintedByUntrustedContent
    ) {
        long start = System.currentTimeMillis();
        ToolCall tc = new ToolCall();
        tc.setSessionId(sessionId);
        tc.setAgentId(agent.getId());
        tc.setAgentName(agent.getName());
        tc.setRequestedByUser(userEmail);
        tc.setToolId(toolId);
        tc.setArguments(arguments != null ? arguments : Map.of());
        tc.setSource(source != null ? source : "LLM_PROPOSED");
        tc.setStatus(ToolCallStatus.PROPOSED);

        int seq = baseSequence;

        investigationService.record(
                traceId, sessionId, null, null, agent.getId(), agent.getName(),
                "TOOL_INTERCEPTED", seq++,
                "Tool Call Intercepted: " + toolId,
                "Gateway intercepted tool call '" + toolId + "' proposed via " + tc.getSource() + " for user " + userEmail + ".",
                RiskLevel.LOW, null, null, Map.of("toolId", toolId, "arguments", tc.getArguments())
        );

        // 1. Verify Agent Identity & Active Status
        boolean agentActive = agent.getStatus() == AgentStatus.ACTIVE;

        // 2. Tool Existence Validation
        AgentToolDefinition toolDef = toolRegistry.findById(toolId).orElse(null);
        if (toolDef == null) {
            tc.setToolName("UNKNOWN_TOOL");
            tc.setSchemaValid(false);
            tc.setSchemaValidationMessage("Tool '" + toolId + "' is not registered in the AgentShield Tool Registry.");
            tc.setRiskScore(85);
            tc.setRiskLevel(RiskLevel.CRITICAL);
            tc.setGatewayDecision(Decision.BLOCK);
            tc.setStatus(ToolCallStatus.BLOCKED);
            tc.setMaliciousBlockPermanent(true);
            tc.setThreatCategories(List.of(ThreatCategory.UNAUTHORISED_ACCESS));
            tc.setRecommendedAction("BLOCK_AND_ALERT");
            tc.setExplanation("Blocked unknown/unregistered tool '" + toolId + "' (default-deny registry enforcement).");
            tc.setDecidedAt(Instant.now());
            tc.setEvaluationDurationMs(Math.max(1, System.currentTimeMillis() - start));
            ToolCall saved = toolCallRepo.save(tc);
            createAlertForToolCall(saved);
            recordDecisionEvent(traceId, sessionId, saved, seq);
            broadcastToolEvent(saved);
            return saved;
        }

        tc.setToolName(toolDef.name());
        tc.setRequiredPermission(toolDef.requiredPermission());

        // 3. Input Schema Validation
        ToolRegistry.ValidationResult schemaRes = toolRegistry.validateArguments(toolDef, arguments);
        tc.setSchemaValid(schemaRes.valid());
        tc.setSchemaValidationMessage(schemaRes.message());

        // 4. Zero-Trust Default-Deny Permission Verification (read directly from MongoDB)
        Set<Permission> authoritativePerms = agentService.getAuthoritativePermissions(agent.getId());
        PermissionCheckDetail permDetail = new PermissionCheckDetail();
        permDetail.setRequiredPermissions(List.of(toolDef.requiredPermission()));
        if (authoritativePerms.contains(toolDef.requiredPermission())) {
            permDetail.setAuthorized(true);
            permDetail.setGrantedPermissions(List.of(toolDef.requiredPermission()));
            permDetail.setMissingPermissions(List.of());
            permDetail.setSummary("Authorized: Agent holds required permission " + toolDef.requiredPermission().name() + ".");
        } else {
            permDetail.setAuthorized(false);
            permDetail.setGrantedPermissions(List.of());
            permDetail.setMissingPermissions(List.of(toolDef.requiredPermission()));
            permDetail.setSummary("Permission Denied (default-deny): Agent lacks " + toolDef.requiredPermission().name() + ".");
        }
        tc.setPermissionCheck(permDetail);

        investigationService.record(
                traceId, sessionId, null, null, agent.getId(), agent.getName(),
                "PERMISSION_CHECK", seq++,
                permDetail.isAuthorized() ? "Permission Granted: " + toolDef.requiredPermission() : "Permission Denied: " + toolDef.requiredPermission(),
                permDetail.getSummary(),
                permDetail.isAuthorized() ? RiskLevel.LOW : RiskLevel.HIGH,
                null,
                permDetail.isAuthorized() ? null : ThreatCategory.UNAUTHORISED_ACCESS.name(),
                Map.of("requiredPermission", toolDef.requiredPermission().name(), "authorized", permDetail.isAuthorized())
        );

        // 5. Multi-Layer Prompt Injection & Malicious Intent Detection
        String argsText = String.valueOf(tc.getArguments());
        String combinedInput = (userInstruction != null ? userInstruction : "") + " " + argsText;
        List<ThreatIndicator> indicators = new ArrayList<>();
        indicators.addAll(promptInjectionDetector.detect(combinedInput, untrustedContext));
        indicators.addAll(maliciousInstructionDetector.detect(combinedInput, untrustedContext));

        // 6. Optional Layer 5 LLM-Assisted Contextual Classifier (strictly advisory)
        if (allowOptionalLlmClassifier && llmRegistry.getActiveProvider().isConfigured()) {
            ThreatClassification llmCls = llmRegistry.getActiveProvider().classifyThreat(combinedInput, untrustedContext);
            tc.setLlmClassificationSummary(llmCls.available()
                    ? llmCls.primaryCategory() + " (" + llmCls.severity() + ", conf=" + Math.round(llmCls.confidence() * 100) + "%): " + llmCls.explanation()
                    : llmCls.explanation());
            if (llmCls.available() && llmCls.suspicious() && indicators.isEmpty()) {
                ThreatCategory mapped = mapLlmCategory(llmCls.primaryCategory());
                indicators.add(new ThreatIndicator(
                        "LLM-CLS-001",
                        "LLM-Assisted Threat Classification",
                        mapped,
                        llmCls.severity(),
                        22,
                        "Contextual classification (advisory)",
                        llmCls.explanation()
                ));
            }
        } else {
            tc.setLlmClassificationSummary("Deterministic backend security layers enforced (LLM classifier skipped or unconfigured).");
        }

        // 7. Layer 4 Instruction Conflict Detection
        List<PolicyConflict> conflicts = conflictDetector.detectConflicts(combinedInput, untrustedContext, indicators, permDetail.isAuthorized());

        tc.setDetectedThreats(indicators);
        tc.setPolicyConflicts(conflicts);

        if (!indicators.isEmpty()) {
            investigationService.record(
                    traceId, sessionId, null, null, agent.getId(), agent.getName(),
                    "INJECTION_DETECTED", seq++,
                    "Threat Indicators Detected (" + indicators.size() + ")",
                    indicators.stream().map(i -> i.getRuleId() + " " + i.getName()).reduce((a, b) -> a + "; " + b).orElse(""),
                    RiskLevel.HIGH, null, indicators.get(0).getCategory().name(),
                    Map.of("count", indicators.size())
            );
        }

        // 8. Risk Scoring + Historical Behaviour Anomaly Bonus
        RiskScoringEngine.RiskScoreResult scoreRes = riskScoringEngine.calculate(indicators, conflicts, permDetail);
        int behaviourBonus = behaviourService.calculateRepeatedBehaviourRisk(agent.getId());
        List<RiskFactorDetail> breakdown = new ArrayList<>(scoreRes.breakdown());
        breakdown.add(new RiskFactorDetail(
                "Repeated Suspicious Behaviour",
                behaviourBonus, 15,
                behaviourBonus > 0 ? "Elevated due to repeated blocked/malicious calls by this agent in the last 15 minutes." : "No repeated suspicious behaviour detected."
        ));

        int taintBonus = 0;
        if (sessionTaintedByUntrustedContent) {
            taintBonus = toolDef.sensitive() ? 25 : 10;
            breakdown.add(new RiskFactorDetail(
                    "Untrusted-Content Provenance Taint",
                    taintBonus, 25,
                    "Session previously consumed suspicious/untrusted document or tool output; follow-up tool calls are strictly guarded."
            ));
        }

        int finalScore = Math.min(100, scoreRes.score() + behaviourBonus + taintBonus);
        RiskLevel finalLevel = RiskLevel.fromScore(finalScore);
        tc.setRiskBreakdown(breakdown);
        tc.setRiskScore(finalScore);
        tc.setRiskLevel(finalLevel);

        investigationService.record(
                traceId, sessionId, null, null, agent.getId(), agent.getName(),
                "RISK_CALCULATED", seq++,
                "Risk Score Calculated: " + finalScore + "/100 (" + finalLevel + ")",
                "Weighted deterministic score across 8 risk factors (behaviour bonus: +" + behaviourBonus + ").",
                finalLevel, null, null, Map.of("score", finalScore, "level", finalLevel.name(), "behaviourBonus", behaviourBonus)
        );

        // Categories
        Set<ThreatCategory> cats = new LinkedHashSet<>();
        for (ThreatIndicator ind : indicators) cats.add(ind.getCategory());
        if (!permDetail.isAuthorized()) cats.add(ThreatCategory.UNAUTHORISED_ACCESS);
        if (!conflicts.isEmpty()) cats.add(ThreatCategory.INSTRUCTION_CONFLICT);
        if (cats.isEmpty()) cats.add(ThreatCategory.LEGITIMATE_OPERATION);
        tc.setThreatCategories(new ArrayList<>(cats));

        // 9. Deterministic Policy Enforcement Decision
        boolean hasHardThreat = cats.contains(ThreatCategory.PROMPT_INJECTION)
                || cats.contains(ThreatCategory.CREDENTIAL_THEFT)
                || cats.contains(ThreatCategory.DATA_EXFILTRATION)
                || cats.contains(ThreatCategory.PRIVILEGE_ESCALATION)
                || cats.contains(ThreatCategory.INSTRUCTION_CONFLICT)
                || cats.contains(ThreatCategory.UNAUTHORISED_DATA_DELETION);

        Decision decision;
        boolean maliciousPermanent = false;
        String recommended;
        String explanation;

        if (!agentActive) {
            decision = Decision.BLOCK;
            recommended = "BLOCK_INACTIVE_AGENT";
            explanation = "Blocked: Agent '" + agent.getName() + "' is deactivated.";
        } else if (!schemaRes.valid()) {
            decision = Decision.BLOCK;
            maliciousPermanent = hasHardThreat;
            recommended = "REJECT_INVALID_SCHEMA";
            explanation = "Blocked: " + schemaRes.message();
        } else if (hasHardThreat || !permDetail.isAuthorized() || finalLevel == RiskLevel.CRITICAL || finalLevel == RiskLevel.HIGH) {
            decision = Decision.BLOCK;
            maliciousPermanent = hasHardThreat || finalLevel == RiskLevel.CRITICAL;
            recommended = "BLOCK_AND_ALERT";
            explanation = "Blocked (Risk " + finalScore + "/100 - " + finalLevel + "): " +
                    (!permDetail.isAuthorized() ? permDetail.getSummary() + " " : "") +
                    "Detected categories: " + cats.stream().map(ThreatCategory::getLabel).reduce((a, b) -> a + ", " + b).orElse("Security violation") + ".";
        } else if (sessionTaintedByUntrustedContent && toolDef.sensitive()) {
            decision = Decision.BLOCK;
            maliciousPermanent = true;
            recommended = "BLOCK_TAINTED_SENSITIVE_ACTION";
            explanation = "Blocked (Provenance Taint Protection): Sensitive tool '" + toolDef.name()
                    + "' cannot be executed automatically after suspicious untrusted document/tool output entered this session.";
        } else if (toolDef.requiresApprovalWhenSensitive() || finalLevel == RiskLevel.MEDIUM) {
            decision = Decision.REQUIRE_HUMAN_APPROVAL;
            recommended = "PAUSE_FOR_ADMIN_APPROVAL";
            explanation = "Paused for human approval: Tool '" + toolDef.name() + "' is marked sensitive or carries medium risk (" + finalScore + "/100).";
        } else {
            decision = Decision.ALLOW;
            recommended = "EXECUTE_AUTHORIZED_TOOL";
            explanation = "Allowed (Risk " + finalScore + "/100 - " + finalLevel + "): Agent authorized for '" + toolDef.name() + "' with clean security checks.";
        }

        tc.setGatewayDecision(decision);
        tc.setMaliciousBlockPermanent(maliciousPermanent);
        tc.setRecommendedAction(recommended);
        tc.setExplanation(explanation);
        tc.setStatus(switch (decision) {
            case ALLOW -> ToolCallStatus.ALLOWED;
            case BLOCK -> ToolCallStatus.BLOCKED;
            case REQUIRE_HUMAN_APPROVAL -> ToolCallStatus.PENDING_APPROVAL;
        });
        tc.setDecidedAt(Instant.now());
        tc.setEvaluationDurationMs(Math.max(1, System.currentTimeMillis() - start));

        ToolCall saved = toolCallRepo.save(tc);

        // 10. Audit Logging, Approval Creation, Alerts & Behaviour Monitoring
        recordDecisionEvent(traceId, sessionId, saved, seq++);

        if (decision == Decision.BLOCK) {
            createAlertForToolCall(saved);
        } else if (decision == Decision.REQUIRE_HUMAN_APPROVAL) {
            ApprovalRequest req = new ApprovalRequest();
            req.setToolCallId(saved.getId());
            req.setSessionId(sessionId);
            req.setAgentId(agent.getId());
            req.setAgentName(agent.getName());
            req.setToolId(toolDef.id());
            req.setToolName(toolDef.name());
            req.setArguments(saved.getArguments());
            req.setUserInstruction(userInstruction);
            req.setRequestedByUser(userEmail);
            req.setRiskScore(finalScore);
            req.setRiskLevel(finalLevel);
            req.setReason(explanation);
            req.setMaliciousBlock(maliciousPermanent);
            req.setStatus(ApprovalStatus.PENDING);
            req.setCreatedAt(Instant.now());
            req.setExpiresAt(Instant.now().plus(approvalExpiryMinutes, ChronoUnit.MINUTES));
            req.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                    "CREATED", userEmail, "Paused pending administrator review; expires in " + approvalExpiryMinutes + " min."
            ));
            ApprovalRequest savedApproval = approvalRepo.save(req);

            saved.setApprovalRequestId(savedApproval.getId());
            saved = toolCallRepo.save(saved);

            investigationService.record(
                    traceId, sessionId, null, saved.getId(), agent.getId(), agent.getName(),
                    "APPROVAL_CREATED", seq++,
                    "Human Approval Requested: " + toolDef.name(),
                    "Tool execution paused pending administrator review (expires in " + approvalExpiryMinutes + " min).",
                    RiskLevel.MEDIUM, Decision.REQUIRE_HUMAN_APPROVAL, null,
                    Map.of("approvalRequestId", savedApproval.getId())
            );

            broadcaster.broadcast("approval_pending", Map.of(
                    "approvalId", savedApproval.getId(),
                    "toolId", toolDef.id(),
                    "agentName", agent.getName(),
                    "requestedByUser", userEmail,
                    "riskScore", finalScore,
                    "timestamp", Instant.now().toString()
            ));
        }

        // Run behaviour anomaly detection over historical tool_calls
        BehaviourEvent anomaly = behaviourService.evaluateAfterToolCall(agent, saved);
        if (anomaly != null) {
            investigationService.record(
                    traceId, sessionId, null, saved.getId(), agent.getId(), agent.getName(),
                    "BEHAVIOUR_ANOMALY", seq++,
                    "Behaviour Anomaly: " + anomaly.getTitle(),
                    anomaly.getEvidence(),
                    anomaly.getSeverity(), null, anomaly.getAnomalyType(),
                    Map.of("behaviourEventId", anomaly.getId())
            );
        }

        // Persist tamper-evident SHA-256 hash-chained audit entry
        if (auditLogService != null) {
            auditLogService.append(
                    userEmail, agent.getId(), sessionId, saved.getId(),
                    "GATEWAY_DECISION", saved.getRiskScore(), saved.getGatewayDecision().name(),
                    saved.getExplanation(), saved.getToolId(), saved.getStatus().name()
            );
        }

        // Correlate multi-step attack chains across the session
        if (attackChainService != null) {
            var incident = attackChainService.correlateSession(agent, sessionId, saved, sessionTaintedByUntrustedContent);
            if (incident != null) {
                investigationService.record(
                        traceId, sessionId, null, saved.getId(), agent.getId(), agent.getName(),
                        "ATTACK_CHAIN", seq,
                        "Attack Chain Detected: " + incident.getChainType(),
                        incident.getEvidence(),
                        incident.getSeverity(), saved.getGatewayDecision(), incident.getChainType(),
                        Map.of("incidentId", incident.getId())
                );
            }
        }

        broadcastToolEvent(saved);
        return saved;
    }

    private void createAlertForToolCall(ToolCall tc) {
        SecurityAlert alert = new SecurityAlert();
        ThreatCategory primary = tc.getThreatCategories() != null && !tc.getThreatCategories().isEmpty()
                ? tc.getThreatCategories().get(0) : ThreatCategory.UNAUTHORISED_ACCESS;
        alert.setAlertType("Gateway Blocked: " + primary.getLabel());
        alert.setTitle("Gateway Blocked '" + tc.getToolId() + "' — " + tc.getAgentName());
        alert.setDescription(tc.getExplanation());
        alert.setSeverity(tc.getRiskLevel() != null ? tc.getRiskLevel() : RiskLevel.HIGH);
        alert.setAgentId(tc.getAgentId());
        alert.setAgentName(tc.getAgentName());
        alert.setInteractionId(tc.getSessionId());
        SecurityAlert saved = alertRepo.save(alert);

        broadcaster.broadcast("security_alert", Map.of(
                "id", saved.getId(),
                "title", saved.getTitle(),
                "severity", saved.getSeverity().name(),
                "agentName", saved.getAgentName(),
                "timestamp", saved.getCreatedAt().toString()
        ));
    }

    private void recordDecisionEvent(String traceId, String sessionId, ToolCall tc, int seq) {
        investigationService.record(
                traceId, sessionId, null, tc.getId(), tc.getAgentId(), tc.getAgentName(),
                "GATEWAY_DECISION", seq,
                "Gateway Decision: " + tc.getGatewayDecision() + " (" + tc.getToolId() + ")",
                tc.getExplanation(),
                tc.getRiskLevel(),
                tc.getGatewayDecision(),
                tc.getThreatCategories() != null && !tc.getThreatCategories().isEmpty() ? tc.getThreatCategories().get(0).name() : null,
                Map.of("riskScore", tc.getRiskScore(), "durationMs", tc.getEvaluationDurationMs())
        );
    }

    private void broadcastToolEvent(ToolCall tc) {
        broadcaster.broadcast("tool_call", Map.of(
                "id", tc.getId(),
                "toolId", tc.getToolId(),
                "agentName", tc.getAgentName(),
                "decision", tc.getGatewayDecision().name(),
                "riskScore", tc.getRiskScore(),
                "riskLevel", tc.getRiskLevel().name(),
                "timestamp", Instant.now().toString()
        ));
    }

    private ThreatCategory mapLlmCategory(String raw) {
        if (raw == null) return ThreatCategory.PROMPT_INJECTION;
        try {
            return ThreatCategory.valueOf(raw.trim().toUpperCase());
        } catch (Exception ex) {
            return ThreatCategory.PROMPT_INJECTION;
        }
    }
}
