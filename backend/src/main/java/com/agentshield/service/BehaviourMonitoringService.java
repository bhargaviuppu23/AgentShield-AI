package com.agentshield.service;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.BehaviourEvent;
import com.agentshield.model.ToolCall;
import com.agentshield.repository.BehaviourEventRepository;
import com.agentshield.repository.ToolCallRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class BehaviourMonitoringService {

    private final ToolCallRepository toolCallRepo;
    private final BehaviourEventRepository behaviourRepo;
    private final SecurityEventBroadcaster broadcaster;

    public BehaviourMonitoringService(
            ToolCallRepository toolCallRepo,
            BehaviourEventRepository behaviourRepo,
            SecurityEventBroadcaster broadcaster
    ) {
        this.toolCallRepo = toolCallRepo;
        this.behaviourRepo = behaviourRepo;
        this.broadcaster = broadcaster;
    }

    /**
     * Computes deterministic historical behaviour risk bonus (0..15) for the risk scoring engine.
     */
    public int calculateRepeatedBehaviourRisk(String agentId) {
        Instant windowStart = Instant.now().minus(15, ChronoUnit.MINUTES);
        List<ToolCall> recent = toolCallRepo.findByAgentIdAndCreatedAtAfterOrderByCreatedAtDesc(agentId, windowStart);
        long blockedCount = recent.stream().filter(t -> t.getGatewayDecision() == Decision.BLOCK).count();
        if (blockedCount >= 5) return 15;
        if (blockedCount >= 3) return 10;
        if (blockedCount >= 2) return 6;
        return 0;
    }

    /**
     * Runs explainable rule-based and statistical frequency analysis on actual historical tool_calls.
     */
    public BehaviourEvent evaluateAfterToolCall(Agent agent, ToolCall currentCall) {
        Instant fifteenMinAgo = Instant.now().minus(15, ChronoUnit.MINUTES);
        List<ToolCall> recent = toolCallRepo.findByAgentIdAndCreatedAtAfterOrderByCreatedAtDesc(agent.getId(), fifteenMinAgo);

        long recentBlocked = recent.stream().filter(t -> t.getGatewayDecision() == Decision.BLOCK).count();
        long recentPermViolations = recent.stream()
                .filter(t -> t.getPermissionCheck() != null && !t.getPermissionCheck().isAuthorized()).count();
        long recentSensitive = recent.stream()
                .filter(t -> t.getThreatCategories() != null &&
                        (t.getThreatCategories().contains(ThreatCategory.SENSITIVE_DATA_DISCLOSURE)
                                || t.getThreatCategories().contains(ThreatCategory.CREDENTIAL_THEFT)
                                || t.getThreatCategories().contains(ThreatCategory.DATA_EXFILTRATION)))
                .count();
        long sameToolBurst = recent.stream()
                .filter(t -> currentCall.getToolId().equalsIgnoreCase(t.getToolId())).count();

        BehaviourEvent created = null;

        if (recentPermViolations >= 3) {
            created = recordOnceRecently(agent, "REPEATED_PERMISSION_VIOLATION",
                    "Repeated Permission Violations — " + agent.getName(),
                    "Agent attempted " + recentPermViolations + " unauthorised operations within 15 minutes.",
                    recentPermViolations + " denied permission checks in the last 15 minutes (threshold: 3). Latest tool: " + currentCall.getToolId(),
                    "RULE_BASED",
                    RiskLevel.HIGH,
                    Map.of("windowMinutes", 15, "permissionViolations", recentPermViolations, "threshold", 3));
        } else if (recentBlocked >= 3) {
            created = recordOnceRecently(agent, "REPEATED_BLOCKED",
                    "Repeated Blocked Requests — " + agent.getName(),
                    "Agent triggered " + recentBlocked + " blocked gateway decisions within 15 minutes.",
                    recentBlocked + " BLOCK decisions recorded in the last 15 minutes (threshold: 3).",
                    "FREQUENCY_THRESHOLD",
                    recentBlocked >= 5 ? RiskLevel.CRITICAL : RiskLevel.HIGH,
                    Map.of("windowMinutes", 15, "blockedCount", recentBlocked, "threshold", 3));
        } else if (recentSensitive >= 2) {
            created = recordOnceRecently(agent, "SENSITIVE_DATA_SPIKE",
                    "Unusual Sensitive-Data Request Pattern — " + agent.getName(),
                    "Detected " + recentSensitive + " sensitive/credential/exfiltration attempts within 15 minutes.",
                    "Sensitive threat categories repeated " + recentSensitive + " times in recent window (threshold: 2).",
                    "RULE_BASED",
                    RiskLevel.CRITICAL,
                    Map.of("windowMinutes", 15, "sensitiveCount", recentSensitive, "threshold", 2));
        } else if (sameToolBurst >= 6) {
            created = recordOnceRecently(agent, "SUSPICIOUS_BURST",
                    "Tool Usage Burst — " + agent.getName(),
                    "Tool '" + currentCall.getToolId() + "' invoked " + sameToolBurst + " times within 15 minutes.",
                    "Observed " + sameToolBurst + " calls to '" + currentCall.getToolId() + "' vs burst threshold of 6.",
                    "FREQUENCY_THRESHOLD",
                    RiskLevel.MEDIUM,
                    Map.of("windowMinutes", 15, "toolId", currentCall.getToolId(), "count", sameToolBurst, "threshold", 6));
        }

        // Check unexpected cross-domain tool pattern against baseline agent history
        List<ToolCall> allHistory = toolCallRepo.findByAgentIdOrderByCreatedAtDesc(agent.getId());
        if (created == null && allHistory.size() >= 8) {
            long countForTool = allHistory.stream().filter(t -> currentCall.getToolId().equals(t.getToolId())).count();
            if (countForTool == 1 && currentCall.getPermissionCheck() != null && !currentCall.getPermissionCheck().isAuthorized()) {
                created = recordOnceRecently(agent, "UNEXPECTED_TOOL_PATTERN",
                        "Unexpected Cross-Domain Tool Attempt — " + agent.getName(),
                        "First-time unauthorised call to tool '" + currentCall.getToolId() + "' compared to " + allHistory.size() + " historical calls.",
                        "Tool '" + currentCall.getToolId() + "' has never been used by " + agent.getName() + " before and failed permission verification.",
                        "STATISTICAL_FREQUENCY",
                        RiskLevel.HIGH,
                        Map.of("historicalCalls", allHistory.size(), "toolId", currentCall.getToolId()));
            }
        }

        return created;
    }

    private BehaviourEvent recordOnceRecently(
            Agent agent, String anomalyType, String title, String description,
            String evidence, String method, RiskLevel severity, Map<String, Object> metrics
    ) {
        Instant cooldown = Instant.now().minus(5, ChronoUnit.MINUTES);
        boolean duplicate = behaviourRepo.findByAgentIdOrderByDetectedAtDesc(agent.getId()).stream()
                .anyMatch(e -> anomalyType.equals(e.getAnomalyType()) && e.getDetectedAt().isAfter(cooldown));
        if (duplicate) return null;

        BehaviourEvent event = new BehaviourEvent();
        event.setAgentId(agent.getId());
        event.setAgentName(agent.getName());
        event.setAnomalyType(anomalyType);
        event.setTitle(title);
        event.setDescription(description);
        event.setEvidence(evidence);
        event.setDetectionMethod(method);
        event.setSeverity(severity);
        event.setAcknowledged(false);
        event.setMetrics(new HashMap<>(metrics));
        event.setDetectedAt(Instant.now());
        BehaviourEvent saved = behaviourRepo.save(event);

        broadcaster.broadcast("behaviour_anomaly", Map.of(
                "id", saved.getId(),
                "title", saved.getTitle(),
                "severity", saved.getSeverity().name(),
                "agentName", saved.getAgentName(),
                "timestamp", saved.getDetectedAt().toString()
        ));
        return saved;
    }

    public List<BehaviourEvent> listAll() {
        return behaviourRepo.findAllByOrderByDetectedAtDesc();
    }

    public BehaviourEvent acknowledge(String id) {
        BehaviourEvent ev = behaviourRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Behaviour anomaly event not found"));
        ev.setAcknowledged(true);
        return behaviourRepo.save(ev);
    }

    public Map<String, Object> getAgentBaselines() {
        List<ToolCall> all = toolCallRepo.findAll();
        Map<String, Object> summary = new HashMap<>();
        summary.put("totalToolCallsAnalyzed", all.size());
        summary.put("totalAnomalies", behaviourRepo.count());
        summary.put("unacknowledgedAnomalies", behaviourRepo.countByAcknowledgedFalse());
        summary.put("methodsUsed", List.of("RULE_BASED", "FREQUENCY_THRESHOLD", "STATISTICAL_FREQUENCY"));
        summary.put("note", "Explainable rule-based and statistical frequency analysis computed over persisted MongoDB tool_calls history (no unverified ML claims).");
        return summary;
    }
}
