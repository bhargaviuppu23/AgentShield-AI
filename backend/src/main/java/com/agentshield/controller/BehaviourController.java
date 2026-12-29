package com.agentshield.controller;

import com.agentshield.model.BehaviourEvent;
import com.agentshield.service.BehaviourMonitoringService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/behaviour")
@PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
@Tag(name = "Behaviour Monitoring", description = "Explainable rule-based and statistical agent behaviour anomaly detection")
public class BehaviourController {

    private final BehaviourMonitoringService behaviourService;

    public BehaviourController(BehaviourMonitoringService behaviourService) {
        this.behaviourService = behaviourService;
    }

    @GetMapping("/events")
    @Operation(summary = "List detected agent behaviour anomalies")
    public ResponseEntity<List<BehaviourEvent>> listEvents() {
        return ResponseEntity.ok(behaviourService.listAll());
    }

    @GetMapping("/baselines")
    @Operation(summary = "Get explainable behaviour monitoring summary and methods used")
    public ResponseEntity<Map<String, Object>> baselines() {
        return ResponseEntity.ok(behaviourService.getAgentBaselines());
    }

    @PutMapping("/events/{id}/acknowledge")
    @Operation(summary = "Acknowledge a behaviour anomaly event")
    public ResponseEntity<BehaviourEvent> acknowledge(@PathVariable String id) {
        return ResponseEntity.ok(behaviourService.acknowledge(id));
    }
}
