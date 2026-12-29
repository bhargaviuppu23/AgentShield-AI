package com.agentshield.service;

import com.agentshield.enums.AlertStatus;
import com.agentshield.enums.ApprovalStatus;
import com.agentshield.enums.Decision;
import com.agentshield.enums.InteractionStatus;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Agent;
import com.agentshield.model.Interaction;
import com.agentshield.model.ToolCall;
import com.agentshield.repository.AgentRepository;
import com.agentshield.repository.AgentSessionRepository;
import com.agentshield.repository.ApprovalRequestRepository;
import com.agentshield.repository.BehaviourEventRepository;
import com.agentshield.repository.InteractionRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.ToolCallRepository;
import org.springframework.stereotype.Service;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

@Service
public class DashboardService {

    private final AgentRepository agentRepository;
    private final InteractionRepository interactionRepository;
    private final SecurityAlertRepository alertRepository;
    private final AgentSessionRepository sessionRepository;
    private final ToolCallRepository toolCallRepository;
    private final ApprovalRequestRepository approvalRepository;
    private final BehaviourEventRepository behaviourRepository;

    public DashboardService(
            AgentRepository agentRepository,
            InteractionRepository interactionRepository,
            SecurityAlertRepository alertRepository,
            AgentSessionRepository sessionRepository,
            ToolCallRepository toolCallRepository,
            ApprovalRequestRepository approvalRepository,
            BehaviourEventRepository behaviourRepository
    ) {
        this.agentRepository = agentRepository;
        this.interactionRepository = interactionRepository;
        this.alertRepository = alertRepository;
        this.sessionRepository = sessionRepository;
        this.toolCallRepository = toolCallRepository;
        this.approvalRepository = approvalRepository;
        this.behaviourRepository = behaviourRepository;
    }

    public Map<String, Object> getStats() {
        List<Interaction> interactions = interactionRepository.findAll();
        List<ToolCall> toolCalls = toolCallRepository.findAll();
        long totalAgents = agentRepository.count();
        long activeAgents = agentRepository.findAll().stream()
                .filter(a -> a.getStatus() == com.agentshield.enums.AgentStatus.ACTIVE).count();
        long totalInteractions = interactions.size() + sessionRepository.count();
        long safe = interactions.stream().filter(i -> i.getDecision() == Decision.ALLOW).count();
        long blocked = interactions.stream().filter(i -> i.getDecision() == Decision.BLOCK).count();
        long pendingInteractionApprovals = interactions.stream().filter(i -> i.getStatus() == InteractionStatus.PENDING_APPROVAL).count();
        long pendingGatewayApprovals = approvalRepository.countByStatus(ApprovalStatus.PENDING);
        long pendingApprovals = pendingInteractionApprovals + pendingGatewayApprovals;
        long criticalThreats = interactions.stream().filter(i -> i.getRiskLevel() == RiskLevel.CRITICAL).count()
                + toolCalls.stream().filter(t -> t.getRiskLevel() == RiskLevel.CRITICAL).count();
        long openAlerts = alertRepository.countByStatus(AlertStatus.NEW);
        long criticalAlerts = alertRepository.findAll().stream()
                .filter(a -> a.getSeverity() == RiskLevel.CRITICAL && a.getStatus() != AlertStatus.RESOLVED).count();
        boolean hasDemoData = interactions.stream().anyMatch(Interaction::isDemonstrationData);

        long actualToolCalls = toolCalls.size();
        long allowedToolCalls = toolCalls.stream().filter(t -> t.getGatewayDecision() == Decision.ALLOW).count();
        long blockedToolCalls = toolCalls.stream().filter(t -> t.getGatewayDecision() == Decision.BLOCK).count();
        long promptInjections = interactions.stream()
                .filter(i -> i.getThreatCategories() != null && i.getThreatCategories().contains(ThreatCategory.PROMPT_INJECTION)).count()
                + toolCalls.stream()
                .filter(t -> t.getThreatCategories() != null && t.getThreatCategories().contains(ThreatCategory.PROMPT_INJECTION)).count();
        long permViolations = interactions.stream()
                .filter(i -> i.getPermissionCheck() != null && !i.getPermissionCheck().isAuthorized()).count()
                + toolCalls.stream()
                .filter(t -> t.getPermissionCheck() != null && !t.getPermissionCheck().isAuthorized()).count();
        long behaviourAnomalies = behaviourRepository.count();

        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("totalAgents", totalAgents);
        stats.put("activeAgents", activeAgents);
        stats.put("totalInteractions", totalInteractions);
        stats.put("safeInteractions", safe);
        stats.put("blockedInteractions", blocked);
        stats.put("pendingHumanApprovals", pendingApprovals);
        stats.put("criticalThreats", criticalThreats);
        stats.put("openAlerts", openAlerts);
        stats.put("criticalAlerts", criticalAlerts);
        stats.put("actualToolCalls", actualToolCalls);
        stats.put("allowedToolCalls", allowedToolCalls);
        stats.put("blockedToolCalls", blockedToolCalls);
        stats.put("promptInjectionAttempts", promptInjections);
        stats.put("permissionViolations", permViolations);
        stats.put("behaviourAnomalies", behaviourAnomalies);
        stats.put("hasDemonstrationData", hasDemoData);
        return stats;
    }

    public List<Map<String, Object>> getToolExecutionActivity() {
        List<ToolCall> calls = toolCallRepository.findAll();
        Map<String, long[]> buckets = new LinkedHashMap<>();
        for (ToolCall tc : calls) {
            long[] arr = buckets.computeIfAbsent(tc.getToolId(), k -> new long[3]); // allowed, blocked, pending
            if (tc.getGatewayDecision() == Decision.ALLOW) arr[0]++;
            else if (tc.getGatewayDecision() == Decision.BLOCK) arr[1]++;
            else arr[2]++;
        }
        List<Map<String, Object>> out = new ArrayList<>();
        buckets.forEach((toolId, arr) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("toolId", toolId);
            row.put("allowed", arr[0]);
            row.put("blocked", arr[1]);
            row.put("pending", arr[2]);
            row.put("total", arr[0] + arr[1] + arr[2]);
            out.add(row);
        });
        return out;
    }

    public List<Map<String, Object>> getRiskDistribution() {
        List<Interaction> interactions = interactionRepository.findAll();
        Map<RiskLevel, Long> counts = new LinkedHashMap<>();
        counts.put(RiskLevel.LOW, 0L);
        counts.put(RiskLevel.MEDIUM, 0L);
        counts.put(RiskLevel.HIGH, 0L);
        counts.put(RiskLevel.CRITICAL, 0L);

        for (Interaction i : interactions) {
            if (i.getRiskLevel() != null) {
                counts.put(i.getRiskLevel(), counts.get(i.getRiskLevel()) + 1);
            }
        }

        List<Map<String, Object>> result = new ArrayList<>();
        counts.forEach((level, count) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("level", level.name());
            row.put("count", count);
            result.add(row);
        });
        return result;
    }

    public List<Map<String, Object>> getThreatDistribution() {
        List<Interaction> interactions = interactionRepository.findAll();
        Map<ThreatCategory, Long> counts = new LinkedHashMap<>();
        for (Interaction i : interactions) {
            if (i.getThreatCategories() == null) continue;
            for (ThreatCategory cat : i.getThreatCategories()) {
                counts.put(cat, counts.getOrDefault(cat, 0L) + 1);
            }
        }
        return counts.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .map(entry -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("category", entry.getKey().name());
                    row.put("label", entry.getKey().getLabel());
                    row.put("count", entry.getValue());
                    return row;
                })
                .toList();
    }

    public List<Map<String, Object>> getAgentActivity() {
        List<Agent> agents = agentRepository.findAll();
        List<Interaction> interactions = interactionRepository.findAll();
        List<Map<String, Object>> result = new ArrayList<>();
        for (Agent agent : agents) {
            List<Interaction> agentLogs = interactions.stream()
                    .filter(i -> agent.getId().equals(i.getAgentId()))
                    .toList();
            long safe = agentLogs.stream().filter(i -> i.getDecision() == Decision.ALLOW).count();
            long blocked = agentLogs.stream().filter(i -> i.getDecision() == Decision.BLOCK).count();
            long pending = agentLogs.stream().filter(i -> i.getDecision() == Decision.REQUIRE_HUMAN_APPROVAL).count();
            double avgRisk = agentLogs.isEmpty() ? 0.0
                    : agentLogs.stream().mapToInt(Interaction::getRiskScore).average().orElse(0.0);

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("agentId", agent.getId());
            row.put("agentName", agent.getName());
            row.put("total", agentLogs.size());
            row.put("safe", safe);
            row.put("blocked", blocked);
            row.put("pending", pending);
            row.put("avgRiskScore", Math.round(avgRisk * 10.0) / 10.0);
            result.add(row);
        }
        return result;
    }

    public List<Map<String, Object>> getTimeline() {
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("MMM dd").withZone(ZoneOffset.UTC);
        Map<String, long[]> buckets = new TreeMap<>();
        List<Interaction> interactions = interactionRepository.findAllByOrderByTimestampDesc();

        for (Interaction i : interactions) {
            if (i.getTimestamp() == null) continue;
            String key = fmt.format(i.getTimestamp());
            long[] arr = buckets.computeIfAbsent(key, k -> new long[3]); // safe, blocked, pending
            if (i.getDecision() == Decision.ALLOW) arr[0]++;
            else if (i.getDecision() == Decision.BLOCK) arr[1]++;
            else arr[2]++;
        }

        List<Map<String, Object>> timeline = new ArrayList<>();
        buckets.forEach((date, arr) -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("date", date);
            row.put("safe", arr[0]);
            row.put("blocked", arr[1]);
            row.put("pending", arr[2]);
            row.put("total", arr[0] + arr[1] + arr[2]);
            timeline.add(row);
        });
        return timeline;
    }

    public Map<String, Object> getRecentActivity() {
        List<Interaction> recentInteractions = interactionRepository.findAllByOrderByTimestampDesc()
                .stream().limit(8).toList();
        var recentAlerts = alertRepository.findAllByOrderByCreatedAtDesc()
                .stream().limit(6).toList();

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("recentInteractions", recentInteractions);
        response.put("recentAlerts", recentAlerts);
        return response;
    }
}
