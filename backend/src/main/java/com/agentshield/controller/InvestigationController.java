package com.agentshield.controller;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.InvestigationEvent;
import com.agentshield.service.InvestigationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/investigation")
@PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
@Tag(name = "Attack Investigation", description = "Step-by-step timeline replay for suspicious sessions and gateway decisions")
public class InvestigationController {

    private final InvestigationService investigationService;

    public InvestigationController(InvestigationService investigationService) {
        this.investigationService = investigationService;
    }

    @GetMapping("/traces")
    @Operation(summary = "List filterable investigation traces")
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
    @Operation(summary = "Get ordered event timeline for a specific trace ID")
    public ResponseEntity<List<InvestigationEvent>> getTimeline(@PathVariable String traceId) {
        return ResponseEntity.ok(investigationService.getTimeline(traceId));
    }
}
