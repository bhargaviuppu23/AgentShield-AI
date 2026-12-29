package com.agentshield.service;

import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.ApprovalStatus;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ToolCallStatus;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.ApprovalRequest;
import com.agentshield.model.ToolCall;
import com.agentshield.model.ToolExecutionResult;
import com.agentshield.repository.ApprovalRequestRepository;
import com.agentshield.repository.ToolCallRepository;
import com.agentshield.tools.AgentToolDefinition;
import com.agentshield.tools.ToolExecutionService;
import com.agentshield.tools.ToolRegistry;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class ApprovalService {

    private final ApprovalRequestRepository approvalRepo;
    private final ToolCallRepository toolCallRepo;
    private final AgentService agentService;
    private final ToolRegistry toolRegistry;
    private final ToolExecutionService executionService;
    private final InvestigationService investigationService;
    private final SecurityEventBroadcaster broadcaster;

    public ApprovalService(
            ApprovalRequestRepository approvalRepo,
            ToolCallRepository toolCallRepo,
            AgentService agentService,
            ToolRegistry toolRegistry,
            ToolExecutionService executionService,
            InvestigationService investigationService,
            SecurityEventBroadcaster broadcaster
    ) {
        this.approvalRepo = approvalRepo;
        this.toolCallRepo = toolCallRepo;
        this.agentService = agentService;
        this.toolRegistry = toolRegistry;
        this.executionService = executionService;
        this.investigationService = investigationService;
        this.broadcaster = broadcaster;
    }

    public List<ApprovalRequest> listAll(ApprovalStatus statusFilter) {
        expireStaleRequests();
        return statusFilter == null
                ? approvalRepo.findAllByOrderByCreatedAtDesc()
                : approvalRepo.findByStatusOrderByCreatedAtDesc(statusFilter);
    }

    public ApprovalRequest getById(String id) {
        expireStaleRequests();
        return approvalRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Approval request not found"));
    }

    public Map<String, Object> approve(String id, String note, String adminEmail) {
        ApprovalRequest req = getById(id);
        if (req.getStatus() != ApprovalStatus.PENDING) {
            throw new BadRequestException("Approval request is already " + req.getStatus() + ".");
        }
        if (req.getExpiresAt() != null && Instant.now().isAfter(req.getExpiresAt())) {
            markExpired(req);
            throw new BadRequestException("Approval request has expired and can no longer be executed.");
        }
        // CRITICAL SAFEGUARD: A blocked malicious action can NEVER become executable via approval
        if (req.isMaliciousBlock() || req.getRiskLevel() == RiskLevel.CRITICAL) {
            throw new BadRequestException("Malicious or CRITICAL-risk blocked actions can never be approved for execution.");
        }

        ToolCall toolCall = toolCallRepo.findById(req.getToolCallId())
                .orElseThrow(() -> new ResourceNotFoundException("Associated tool call not found"));
        if (toolCall.isMaliciousBlockPermanent()) {
            throw new BadRequestException("This tool call is permanently blocked by security policy.");
        }

        // Re-validate agent active status and authoritative permissions from MongoDB BEFORE execution
        Agent agent = agentService.findById(req.getAgentId());
        if (agent.getStatus() != AgentStatus.ACTIVE) {
            throw new BadRequestException("Agent '" + agent.getName() + "' is currently INACTIVE. Cannot execute.");
        }
        AgentToolDefinition toolDef = toolRegistry.findById(req.getToolId())
                .orElseThrow(() -> new BadRequestException("Tool '" + req.getToolId() + "' is no longer registered."));
        Set<Permission> currentPerms = agentService.getAuthoritativePermissions(agent.getId());
        if (!currentPerms.contains(toolDef.requiredPermission())) {
            throw new BadRequestException("Permission re-validation failed: Agent no longer holds " + toolDef.requiredPermission().name() + ".");
        }

        // Execute authorized tool now
        ToolExecutionResult execResult = executionService.executeAuthorizedTool(toolCall, agent, adminEmail);
        toolCall.setStatus(execResult.isSuccess() ? ToolCallStatus.EXECUTED : ToolCallStatus.EXECUTION_FAILED);
        toolCall.setExecutionResultId(execResult.getId());
        toolCallRepo.save(toolCall);

        req.setStatus(ApprovalStatus.APPROVED);
        req.setDecidedBy(adminEmail);
        req.setDecisionNote(note != null && !note.isBlank() ? note.trim() : "Approved after permission and policy re-validation.");
        req.setDecidedAt(Instant.now());
        req.setExecutionResultId(execResult.getId());
        ApprovalRequest saved = approvalRepo.save(req);

        investigationService.record(
                req.getSessionId() != null ? req.getSessionId() : req.getId(),
                req.getSessionId(), null, toolCall.getId(),
                agent.getId(), agent.getName(),
                "APPROVAL_RESOLVED", 90,
                "Approval Granted & Tool Executed: " + req.getToolId(),
                "Approved by " + adminEmail + ". Re-validated permissions passed. " + execResult.getSummary(),
                RiskLevel.LOW, null, null,
                Map.of("approvalId", saved.getId(), "executionResultId", execResult.getId())
        );

        broadcaster.broadcast("approval_resolved", Map.of(
                "approvalId", saved.getId(),
                "status", "APPROVED",
                "toolId", req.getToolId(),
                "decidedBy", adminEmail,
                "timestamp", Instant.now().toString()
        ));

        return Map.of("approval", saved, "executionResult", execResult);
    }

    public ApprovalRequest reject(String id, String note, String adminEmail) {
        ApprovalRequest req = getById(id);
        if (req.getStatus() != ApprovalStatus.PENDING) {
            throw new BadRequestException("Approval request is already " + req.getStatus() + ".");
        }

        req.setStatus(ApprovalStatus.REJECTED);
        req.setDecidedBy(adminEmail);
        req.setDecisionNote(note != null && !note.isBlank() ? note.trim() : "Rejected by administrator.");
        req.setDecidedAt(Instant.now());
        ApprovalRequest saved = approvalRepo.save(req);

        toolCallRepo.findById(req.getToolCallId()).ifPresent(tc -> {
            tc.setStatus(ToolCallStatus.REJECTED);
            toolCallRepo.save(tc);
        });

        investigationService.record(
                req.getSessionId() != null ? req.getSessionId() : req.getId(),
                req.getSessionId(), null, req.getToolCallId(),
                req.getAgentId(), req.getAgentName(),
                "APPROVAL_RESOLVED", 90,
                "Approval Rejected: " + req.getToolId(),
                "Rejected by " + adminEmail + ". Note: " + saved.getDecisionNote(),
                RiskLevel.MEDIUM, null, null,
                Map.of("approvalId", saved.getId())
        );

        broadcaster.broadcast("approval_resolved", Map.of(
                "approvalId", saved.getId(),
                "status", "REJECTED",
                "toolId", req.getToolId(),
                "decidedBy", adminEmail,
                "timestamp", Instant.now().toString()
        ));

        return saved;
    }

    private void expireStaleRequests() {
        Instant now = Instant.now();
        for (ApprovalRequest r : approvalRepo.findByStatusOrderByCreatedAtDesc(ApprovalStatus.PENDING)) {
            if (r.getExpiresAt() != null && now.isAfter(r.getExpiresAt())) {
                markExpired(r);
            }
        }
    }

    private void markExpired(ApprovalRequest req) {
        req.setStatus(ApprovalStatus.EXPIRED);
        req.setDecidedAt(Instant.now());
        req.setDecisionNote("Automatically expired before administrator action.");
        approvalRepo.save(req);
        toolCallRepo.findById(req.getToolCallId()).ifPresent(tc -> {
            tc.setStatus(ToolCallStatus.EXPIRED);
            toolCallRepo.save(tc);
        });
    }
}
