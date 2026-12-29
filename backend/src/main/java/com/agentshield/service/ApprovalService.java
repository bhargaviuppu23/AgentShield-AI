package com.agentshield.service;

import com.agentshield.engine.InstructionConflictDetector;
import com.agentshield.engine.MaliciousInstructionDetector;
import com.agentshield.engine.PromptInjectionDetector;
import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.ApprovalStatus;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ToolCallStatus;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ConflictException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.ApprovalRequest;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.ThreatIndicator;
import com.agentshield.model.ToolCall;
import com.agentshield.model.ToolExecutionResult;
import com.agentshield.repository.ApprovalRequestRepository;
import com.agentshield.repository.ToolCallRepository;
import com.agentshield.tools.AgentToolDefinition;
import com.agentshield.tools.ToolExecutionService;
import com.agentshield.tools.ToolRegistry;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.mongodb.core.FindAndModifyOptions;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class ApprovalService {

    private final ApprovalRequestRepository approvalRepo;
    private final ToolCallRepository toolCallRepo;
    private final AgentService agentService;
    private final ToolRegistry toolRegistry;
    private final ToolExecutionService executionService;
    private final InvestigationService investigationService;
    private final SecurityEventBroadcaster broadcaster;
    private final PromptInjectionDetector promptInjectionDetector;
    private final MaliciousInstructionDetector maliciousDetector;
    private final InstructionConflictDetector conflictDetector;
    private final MongoTemplate mongoTemplate;

    // Fallback atomic transition lock when running without MongoTemplate (e.g., pure unit tests)
    private final ConcurrentHashMap<String, Object> inMemoryLocks = new ConcurrentHashMap<>();

    @Autowired
    public ApprovalService(
            ApprovalRequestRepository approvalRepo,
            ToolCallRepository toolCallRepo,
            AgentService agentService,
            ToolRegistry toolRegistry,
            ToolExecutionService executionService,
            InvestigationService investigationService,
            SecurityEventBroadcaster broadcaster,
            PromptInjectionDetector promptInjectionDetector,
            MaliciousInstructionDetector maliciousDetector,
            InstructionConflictDetector conflictDetector,
            MongoTemplate mongoTemplate
    ) {
        this.approvalRepo = approvalRepo;
        this.toolCallRepo = toolCallRepo;
        this.agentService = agentService;
        this.toolRegistry = toolRegistry;
        this.executionService = executionService;
        this.investigationService = investigationService;
        this.broadcaster = broadcaster;
        this.promptInjectionDetector = promptInjectionDetector;
        this.maliciousDetector = maliciousDetector;
        this.conflictDetector = conflictDetector;
        this.mongoTemplate = mongoTemplate;
    }

    /**
     * Backward-compatible constructor for unit tests without MongoTemplate.
     */
    public ApprovalService(
            ApprovalRequestRepository approvalRepo,
            ToolCallRepository toolCallRepo,
            AgentService agentService,
            ToolRegistry toolRegistry,
            ToolExecutionService executionService,
            InvestigationService investigationService,
            SecurityEventBroadcaster broadcaster
    ) {
        this(approvalRepo, toolCallRepo, agentService, toolRegistry, executionService, investigationService, broadcaster,
                new PromptInjectionDetector(), new MaliciousInstructionDetector(), new InstructionConflictDetector(), null);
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

    /**
     * Atomically locks PENDING -> EXECUTING to prevent duplicate/concurrent execution,
     * re-validates permissions, schema, and security policies, then executes ONCE.
     */
    public Map<String, Object> approve(String id, String note, String adminEmail) {
        expireStaleRequests();
        Instant now = Instant.now();

        // Pre-flight lookup solely for clear diagnostic error messages
        ApprovalRequest existing = approvalRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Approval request not found"));

        if (existing.isMaliciousBlock() || existing.getRiskLevel() == RiskLevel.CRITICAL) {
            appendAuditAndSave(existing, "DENIED_MALICIOUS", adminEmail,
                    "Attempted to approve a permanently blocked malicious/CRITICAL-risk request.");
            throw new BadRequestException("Malicious or CRITICAL-risk blocked actions can never be approved for execution.");
        }
        if (existing.getExpiresAt() != null && now.isAfter(existing.getExpiresAt())) {
            markExpired(existing);
            throw new BadRequestException("Approval request has expired and can no longer be executed.");
        }
        if (existing.getStatus() != ApprovalStatus.PENDING) {
            throw new ConflictException("Approval request is already " + existing.getStatus() + ". Duplicate execution prevented.");
        }

        // 1. Atomic conditional state transition PENDING -> EXECUTING
        ApprovalRequest locked = tryAtomicTransition(id, ApprovalStatus.PENDING, ApprovalStatus.EXECUTING, adminEmail, now);
        if (locked == null) {
            throw new ConflictException("Approval request was already processed or expired by another request.");
        }
        locked.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                "LOCKED_FOR_EXECUTION", adminEmail, "Atomically transitioned PENDING -> EXECUTING."
        ));

        try {
            ToolCall toolCall = toolCallRepo.findById(locked.getToolCallId())
                    .orElseThrow(() -> new ResourceNotFoundException("Associated tool call not found"));
            if (toolCall.isMaliciousBlockPermanent()) {
                throw new BadRequestException("This tool call is permanently blocked by security policy.");
            }

            // 2. Re-validate agent active status, tool registry, and authoritative MongoDB permissions
            Agent agent = agentService.findById(locked.getAgentId());
            if (agent.getStatus() != AgentStatus.ACTIVE) {
                throw new BadRequestException("Agent '" + agent.getName() + "' is currently INACTIVE. Cannot execute.");
            }
            AgentToolDefinition toolDef = toolRegistry.findById(locked.getToolId())
                    .orElseThrow(() -> new BadRequestException("Tool '" + locked.getToolId() + "' is no longer registered."));
            Set<Permission> currentPerms = agentService.getAuthoritativePermissions(agent.getId());
            if (!currentPerms.contains(toolDef.requiredPermission())) {
                throw new BadRequestException("Permission re-validation failed: Agent no longer holds " + toolDef.requiredPermission().name() + ".");
            }
            locked.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                    "PERMISSION_REVALIDATED", adminEmail, "Verified active agent and permission " + toolDef.requiredPermission().name() + "."
            ));

            // 3. Re-validate strict tool argument schema
            ToolRegistry.ValidationResult schemaCheck = toolRegistry.validateArguments(toolDef, locked.getArguments());
            if (!schemaCheck.valid()) {
                throw new BadRequestException("Argument re-validation failed: " + schemaCheck.message());
            }

            // 4. Re-validate prompt injection, malicious intent, and policy conflicts
            String combined = (locked.getUserInstruction() != null ? locked.getUserInstruction() : "") + " " + String.valueOf(locked.getArguments());
            List<ThreatIndicator> indicators = new ArrayList<>();
            indicators.addAll(promptInjectionDetector.detect(combined, null));
            indicators.addAll(maliciousDetector.detect(combined, null));
            List<PolicyConflict> conflicts = conflictDetector.detectConflicts(combined, null, indicators, true);
            if (!indicators.isEmpty() || !conflicts.isEmpty()) {
                locked.setMaliciousBlock(true);
                throw new BadRequestException("Policy re-validation failed: malicious or conflicting instructions detected. Execution denied.");
            }
            locked.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                    "POLICY_REVALIDATED", adminEmail, "Strict schema, prompt injection, and policy checks passed."
            ));

            // 5. Execute authorized tool ONCE
            ToolExecutionResult execResult = executionService.executeAuthorizedTool(toolCall, agent, adminEmail, "ADMIN");
            toolCall.setStatus(execResult.isSuccess() ? ToolCallStatus.EXECUTED : ToolCallStatus.EXECUTION_FAILED);
            toolCall.setExecutionResultId(execResult.getId());
            toolCallRepo.save(toolCall);

            String decisionNote = note != null && !note.isBlank() ? note.trim() : "Approved after permission, schema, and policy re-validation.";
            locked.setStatus(ApprovalStatus.APPROVED);
            locked.setDecidedBy(adminEmail);
            locked.setDecisionNote(decisionNote);
            locked.setDecidedAt(Instant.now());
            locked.setExecutionResultId(execResult.getId());
            locked.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                    execResult.isSuccess() ? "EXECUTED" : "EXECUTION_FAILED",
                    adminEmail,
                    execResult.getSummary()
            ));
            ApprovalRequest saved = approvalRepo.save(locked);

            if (investigationService != null) {
                investigationService.record(
                        locked.getSessionId() != null ? locked.getSessionId() : locked.getId(),
                        locked.getSessionId(), null, toolCall.getId(),
                        agent.getId(), agent.getName(),
                        "APPROVAL_RESOLVED", 90,
                        "Approval Granted & Tool Executed: " + locked.getToolId(),
                        "Approved by " + adminEmail + ". Atomic lock + re-validations passed. " + execResult.getSummary(),
                        RiskLevel.LOW, null, null,
                        Map.of("approvalId", saved.getId(), "executionResultId", execResult.getId())
                );
            }

            broadcaster.broadcast("approval_resolved", Map.of(
                    "approvalId", saved.getId(),
                    "status", "APPROVED",
                    "toolId", locked.getToolId(),
                    "requestedByUser", locked.getRequestedByUser() != null ? locked.getRequestedByUser() : "",
                    "decidedBy", adminEmail,
                    "timestamp", Instant.now().toString()
            ));

            return Map.of("approval", saved, "executionResult", execResult);
        } catch (RuntimeException ex) {
            // Roll status safely to REJECTED so a failed policy/permission revalidation cannot be retried into execution
            locked.setStatus(ApprovalStatus.REJECTED);
            locked.setDecidedBy(adminEmail);
            locked.setDecidedAt(Instant.now());
            locked.setDecisionNote("Execution blocked during re-validation: " + ex.getMessage());
            locked.getAuditHistory().add(new ApprovalRequest.AuditEntry("REJECTED", adminEmail, ex.getMessage()));
            approvalRepo.save(locked);
            throw ex;
        }
    }

    public ApprovalRequest reject(String id, String note, String adminEmail) {
        expireStaleRequests();
        ApprovalRequest locked = tryAtomicTransition(id, ApprovalStatus.PENDING, ApprovalStatus.REJECTED, adminEmail, Instant.now());
        if (locked == null) {
            throw new ConflictException("Approval request is already processed or expired.");
        }

        String decisionNote = note != null && !note.isBlank() ? note.trim() : "Rejected by administrator.";
        locked.setDecisionNote(decisionNote);
        locked.setDecidedBy(adminEmail);
        locked.setDecidedAt(Instant.now());
        locked.getAuditHistory().add(new ApprovalRequest.AuditEntry("REJECTED", adminEmail, decisionNote));
        ApprovalRequest saved = approvalRepo.save(locked);

        toolCallRepo.findById(locked.getToolCallId()).ifPresent(tc -> {
            tc.setStatus(ToolCallStatus.REJECTED);
            toolCallRepo.save(tc);
        });

        if (investigationService != null) {
            investigationService.record(
                    locked.getSessionId() != null ? locked.getSessionId() : locked.getId(),
                    locked.getSessionId(), null, locked.getToolCallId(),
                    locked.getAgentId(), locked.getAgentName(),
                    "APPROVAL_RESOLVED", 90,
                    "Approval Rejected: " + locked.getToolId(),
                    "Rejected by " + adminEmail + ". Note: " + decisionNote,
                    RiskLevel.MEDIUM, null, null,
                    Map.of("approvalId", saved.getId())
            );
        }

        broadcaster.broadcast("approval_resolved", Map.of(
                "approvalId", saved.getId(),
                "status", "REJECTED",
                "toolId", locked.getToolId(),
                "requestedByUser", locked.getRequestedByUser() != null ? locked.getRequestedByUser() : "",
                "decidedBy", adminEmail,
                "timestamp", Instant.now().toString()
        ));

        return saved;
    }

    private ApprovalRequest tryAtomicTransition(
            String id,
            ApprovalStatus expectedStatus,
            ApprovalStatus targetStatus,
            String actor,
            Instant now
    ) {
        if (mongoTemplate != null) {
            Criteria criteria = Criteria.where("_id").is(id)
                    .and("status").is(expectedStatus);
            if (targetStatus == ApprovalStatus.EXECUTING) {
                criteria = criteria.and("maliciousBlock").is(false)
                        .and("riskLevel").ne(RiskLevel.CRITICAL)
                        .orOperator(
                                Criteria.where("expiresAt").is(null),
                                Criteria.where("expiresAt").gt(now)
                        );
            }
            Update update = new Update()
                    .set("status", targetStatus)
                    .set("decidedBy", actor)
                    .set("decidedAt", now);
            return mongoTemplate.findAndModify(
                    new Query(criteria),
                    update,
                    FindAndModifyOptions.options().returnNew(true),
                    ApprovalRequest.class
            );
        }

        // Synchronized atomic compare-and-set fallback for unit tests without MongoTemplate
        Object lock = inMemoryLocks.computeIfAbsent(id, k -> new Object());
        synchronized (lock) {
            ApprovalRequest req = approvalRepo.findById(id).orElse(null);
            if (req == null || req.getStatus() != expectedStatus) return null;
            if (targetStatus == ApprovalStatus.EXECUTING) {
                if (req.isMaliciousBlock() || req.getRiskLevel() == RiskLevel.CRITICAL) return null;
                if (req.getExpiresAt() != null && now.isAfter(req.getExpiresAt())) return null;
            }
            req.setStatus(targetStatus);
            req.setDecidedBy(actor);
            req.setDecidedAt(now);
            return approvalRepo.save(req);
        }
    }

    private void appendAuditAndSave(ApprovalRequest req, String action, String actor, String note) {
        req.getAuditHistory().add(new ApprovalRequest.AuditEntry(action, actor, note));
        approvalRepo.save(req);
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
        ApprovalRequest transitioned = tryAtomicTransition(req.getId(), ApprovalStatus.PENDING, ApprovalStatus.EXPIRED, "system-expiry", Instant.now());
        if (transitioned == null) return;
        transitioned.setDecisionNote("Automatically expired before administrator action.");
        transitioned.getAuditHistory().add(new ApprovalRequest.AuditEntry(
                "EXPIRED", "system-expiry", "Automatically expired after exceeding expiry timestamp."
        ));
        approvalRepo.save(transitioned);
        toolCallRepo.findById(transitioned.getToolCallId()).ifPresent(tc -> {
            tc.setStatus(ToolCallStatus.EXPIRED);
            toolCallRepo.save(tc);
        });
    }
}
