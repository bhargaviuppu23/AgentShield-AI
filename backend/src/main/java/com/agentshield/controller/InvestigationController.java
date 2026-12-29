package com.agentshield.controller;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.AttackChainIncident;
import com.agentshield.model.AuditLogEntry;
import com.agentshield.model.InvestigationEvent;
import com.agentshield.service.AttackChainService;
import com.agentshield.service.AuditLogService;
import com.agentshield.service.InvestigationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/investigation")
@PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
@Tag(name = "Attack Investigation & Audit Integrity", description = "Read-only timeline replay, correlated attack-chain incidents, and tamper-evident SHA-256 audit verification")
public class InvestigationController {

    private final InvestigationService investigationService;
    private final AttackChainService attackChainService;
    private final AuditLogService auditLogService;

    public InvestigationController(
            InvestigationService investigationService,
            AttackChainService attackChainService,
            AuditLogService auditLogService
    ) {
        this.investigationService = investigationService;
        this.attackChainService = attackChainService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/traces")
    @Operation(summary = "List filterable investigation traces (read-only)")
    public ResponseEntity<List<Map<String, Object>>> listTraces(
            @RequestParam(required = false) String agentId,
            @RequestParam(required = false) RiskLevel severity,
            @RequestParam(required = false) String threatCategory,
            @RequestParam(required = false) Decision decision,
            @RequestParam(required = false) String search
    ) {
        return ResponseEntity.ok(investigationService.listTraces(agentId, severity, threatCategory, decision, search));
    }

    @GetMapping("/traces/{traceId}")
    @Operation(summary = "Get ordered read-only event timeline for a specific trace ID")
    public ResponseEntity<List<InvestigationEvent>> getTimeline(@PathVariable String traceId) {
        return ResponseEntity.ok(investigationService.getTimeline(traceId));
    }

    @GetMapping("/incidents")
    @Operation(summary = "List correlated multi-step attack-chain incidents")
    public ResponseEntity<List<AttackChainIncident>> listIncidents() {
        return ResponseEntity.ok(attackChainService.listAll());
    }

    @PutMapping("/incidents/{id}/resolve")
    @Operation(summary = "Mark an attack-chain incident resolved")
    public ResponseEntity<AttackChainIncident> resolveIncident(@PathVariable String id, Authentication auth) {
        return ResponseEntity.ok(attackChainService.resolve(id, auth.getName()));
    }

    @GetMapping("/audit-logs")
    @Operation(summary = "List recent tamper-evident SHA-256 hash-chained audit logs")
    public ResponseEntity<List<AuditLogEntry>> listAuditLogs() {
        return ResponseEntity.ok(auditLogService.listRecent());
    }

    @GetMapping("/audit-logs/verify")
    @Operation(summary = "Verify integrity of the entire SHA-256 hash-chained audit log")
    public ResponseEntity<Map<String, Object>> verifyAuditChain() {
        return ResponseEntity.ok(auditLogService.verifyChainIntegrity());
    }
}
