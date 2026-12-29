package com.agentshield.controller;

import com.agentshield.service.DashboardService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/dashboard")
@Tag(name = "Dashboard", description = "Real-time database-backed security monitoring aggregations")
public class DashboardController {

    private final DashboardService dashboardService;

    public DashboardController(DashboardService dashboardService) {
        this.dashboardService = dashboardService;
    }

    @GetMapping("/stats")
    @Operation(summary = "Get summary dashboard KPI cards")
    public ResponseEntity<Map<String, Object>> stats() {
        return ResponseEntity.ok(dashboardService.getStats());
    }

    @GetMapping("/risk-distribution")
    @Operation(summary = "Get distribution of interactions by risk level")
    public ResponseEntity<List<Map<String, Object>>> riskDistribution() {
        return ResponseEntity.ok(dashboardService.getRiskDistribution());
    }

    @GetMapping("/threat-distribution")
    @Operation(summary = "Get frequency of detected threat categories")
    public ResponseEntity<List<Map<String, Object>>> threatDistribution() {
        return ResponseEntity.ok(dashboardService.getThreatDistribution());
    }

    @GetMapping("/activity")
    @Operation(summary = "Get recent interactions and recent alerts")
    public ResponseEntity<Map<String, Object>> activity() {
        return ResponseEntity.ok(dashboardService.getRecentActivity());
    }

    @GetMapping("/agent-activity")
    @Operation(summary = "Get per-agent interaction and decision breakdown")
    public ResponseEntity<List<Map<String, Object>>> agentActivity() {
        return ResponseEntity.ok(dashboardService.getAgentActivity());
    }

    @GetMapping("/timeline")
    @Operation(summary = "Get security events timeline bucketed by date")
    public ResponseEntity<List<Map<String, Object>>> timeline() {
        return ResponseEntity.ok(dashboardService.getTimeline());
    }

    @GetMapping("/tool-activity")
    @Operation(summary = "Get per-tool gateway decision breakdown")
    public ResponseEntity<List<Map<String, Object>>> toolActivity() {
        return ResponseEntity.ok(dashboardService.getToolExecutionActivity());
    }
}
