package com.agentshield.controller;

import com.agentshield.enums.AlertStatus;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.SecurityAlert;
import com.agentshield.service.AlertService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/alerts")
@Tag(name = "Security Alerts", description = "Security alert lifecycle management")
public class AlertController {

    private final AlertService alertService;

    public AlertController(AlertService alertService) {
        this.alertService = alertService;
    }

    @GetMapping
    @Operation(summary = "List alerts with optional search, status, severity, and agent filters")
    public ResponseEntity<List<SecurityAlert>> list(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) RiskLevel severity,
            @RequestParam(required = false) String agentId
    ) {
        return ResponseEntity.ok(alertService.findAllFiltered(search, status, severity, agentId));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get alert details by ID")
    public ResponseEntity<SecurityAlert> getById(@PathVariable String id) {
        return ResponseEntity.ok(alertService.findById(id));
    }

    @PutMapping("/{id}/acknowledge")
    @Operation(summary = "Acknowledge a security alert")
    public ResponseEntity<SecurityAlert> acknowledge(@PathVariable String id, Authentication auth) {
        return ResponseEntity.ok(alertService.acknowledge(id, auth.getName()));
    }

    @PutMapping("/{id}/resolve")
    @Operation(summary = "Resolve a security alert")
    public ResponseEntity<SecurityAlert> resolve(@PathVariable String id, Authentication auth) {
        return ResponseEntity.ok(alertService.resolve(id, auth.getName()));
    }
}
