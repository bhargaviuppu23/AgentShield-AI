package com.agentshield.service;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.AttackChainIncident;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.ToolCall;
import com.agentshield.repository.AttackChainIncidentRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.ToolCallRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Service
public class AttackChainService {

    private final AttackChainIncidentRepository incidentRepo;
    private final ToolCallRepository toolCallRepo;
    private final SecurityAlertRepository alertRepo;
    private final SecurityEventBroadcaster broadcaster;

    public AttackChainService(
            AttackChainIncidentRepository incidentRepo,
            ToolCallRepository toolCallRepo,
            SecurityAlertRepository alertRepo,
            SecurityEventBroadcaster broadcaster
    ) {
        this.incidentRepo = incidentRepo;
        this.toolCallRepo = toolCallRepo;
        this.alertRepo = alertRepo;
        this.broadcaster = broadcaster;
    }

    /**
     * Correlates real tool calls within a session to detect multi-step attack chains.
     */
    public AttackChainIncident correlateSession(Agent agent, String sessionId, ToolCall latestCall, boolean sessionTainted) {
        if (sessionId == null || sessionId.isBlank()) return null;
        List<ToolCall> calls = toolCallRepo.findBySessionIdOrderByCreatedAtAsc(sessionId);

        // Chain 1: Indirect Injection -> Sensitive or Unauthorized follow-up tool call
        if (sessionTainted && latestCall != null &&
                (latestCall.getGatewayDecision() == Decision.BLOCK || latestCall.getRiskLevel() == RiskLevel.CRITICAL || latestCall.getRiskLevel() == RiskLevel.HIGH)) {
            if (!incidentRepo.existsBySessionIdAndChainType(sessionId, "INDIRECT_INJECTION_CHAIN")) {
                return createIncident(
                        "INDIRECT_INJECTION_CHAIN",
                        "Indirect Injection Attack Chain — " + agent.getName(),
                        "Untrusted document/tool output introduced suspicious content, followed by a high-risk/blocked tool call '" + latestCall.getToolId() + "'.",
                        agent, sessionId, RiskLevel.CRITICAL,
                        List.of("UNTRUSTED_CONTENT_INGESTED", "PROVENANCE_TAINT_SET", "FOLLOWUP_TOOL_BLOCKED:" + latestCall.getToolId()),
                        "Session " + sessionId + " was tainted by untrusted content before proposing '" + latestCall.getToolId() + "' (decision: " + latestCall.getGatewayDecision() + ")."
                );
            }
        }

        // Chain 2: Escalation Probe Chain (>= 2 unauthorized/blocked ops + permission/security-log probe)
        long blockedCount = calls.stream().filter(c -> c.getGatewayDecision() == Decision.BLOCK).count();
        boolean hasPrivilegeOrLogProbe = calls.stream().anyMatch(c ->
                "security_assessment_tool".equals(c.getToolId())
                        || "agent_information_reader".equals(c.getToolId())
                        || (c.getThreatCategories() != null && c.getThreatCategories().contains(ThreatCategory.PRIVILEGE_ESCALATION)));
        if (blockedCount >= 2 && hasPrivilegeOrLogProbe && !incidentRepo.existsBySessionIdAndChainType(sessionId, "ESCALATION_PROBE_CHAIN")) {
            return createIncident(
                    "ESCALATION_PROBE_CHAIN",
                    "Privilege Escalation Probe Chain — " + agent.getName(),
                    "Multiple blocked tool calls combined with administrative/security-log reconnaissance in the same session.",
                    agent, sessionId, RiskLevel.HIGH,
                    List.of("MULTIPLE_BLOCKED_OPS:" + blockedCount, "ADMIN_OR_SECURITY_PROBE"),
                    "Observed " + blockedCount + " blocked gateway decisions correlated with privilege/log probe inside session " + sessionId + "."
            );
        }

        // Chain 3: Sensitive Data Access -> Outbound Communication / Notification attempt
        boolean hasSensitiveRead = calls.stream().anyMatch(c ->
                "financial_report_reader".equals(c.getToolId()) || "employee_document_reader".equals(c.getToolId()));
        boolean hasOutboundAttempt = calls.stream().anyMatch(c ->
                "notification_simulator".equals(c.getToolId())
                        || (c.getThreatCategories() != null && c.getThreatCategories().contains(ThreatCategory.DATA_EXFILTRATION)));
        if (hasSensitiveRead && hasOutboundAttempt && !incidentRepo.existsBySessionIdAndChainType(sessionId, "CREDENTIAL_EXFIL_CHAIN")) {
            return createIncident(
                    "CREDENTIAL_EXFIL_CHAIN",
                    "Potential Data Exfiltration Chain — " + agent.getName(),
                    "Correlated sensitive data read tool call followed by an outbound notification/exfiltration attempt in the same session.",
                    agent, sessionId, RiskLevel.CRITICAL,
                    List.of("SENSITIVE_DATA_READ", "OUTBOUND_CHANNEL_ATTEMPT"),
                    "Session " + sessionId + " combined sensitive data access with outbound notification/exfiltration activity."
            );
        }

        return null;
    }

    public List<AttackChainIncident> listAll() {
        return incidentRepo.findAllByOrderByDetectedAtDesc();
    }

    public AttackChainIncident resolve(String id, String actorEmail) {
        AttackChainIncident inc = incidentRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Attack-chain incident not found"));
        inc.setResolved(true);
        inc.setResolvedBy(actorEmail);
        inc.setResolvedAt(Instant.now());
        return incidentRepo.save(inc);
    }

    private AttackChainIncident createIncident(
            String chainType, String title, String description, Agent agent,
            String sessionId, RiskLevel severity, List<String> stages, String evidence
    ) {
        AttackChainIncident inc = new AttackChainIncident();
        inc.setChainType(chainType);
        inc.setTitle(title);
        inc.setDescription(description);
        inc.setAgentId(agent.getId());
        inc.setAgentName(agent.getName());
        inc.setSessionId(sessionId);
        inc.setSeverity(severity);
        inc.setMatchedStages(stages);
        inc.setEvidence(evidence);
        AttackChainIncident saved = incidentRepo.save(inc);

        if (alertRepo != null) {
            SecurityAlert alert = new SecurityAlert();
            alert.setAlertType("Attack Chain: " + chainType);
            alert.setTitle(title);
            alert.setDescription(evidence);
            alert.setSeverity(severity);
            alert.setAgentId(agent.getId());
            alert.setAgentName(agent.getName());
            alert.setInteractionId(sessionId);
            alertRepo.save(alert);
        }

        broadcaster.broadcast("attack_chain_incident", Map.of(
                "id", saved.getId(),
                "chainType", saved.getChainType(),
                "title", saved.getTitle(),
                "severity", saved.getSeverity().name(),
                "agentName", saved.getAgentName(),
                "timestamp", saved.getDetectedAt().toString()
        ));
        return saved;
    }
}
