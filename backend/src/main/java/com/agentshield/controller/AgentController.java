package com.agentshield.controller;

import com.agentshield.dto.AgentRequest;
import com.agentshield.dto.AgentStatusRequest;
import com.agentshield.dto.UpdatePermissionsRequest;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.Agent;
import com.agentshield.model.AgentPermissionRecord;
import com.agentshield.model.Interaction;
import com.agentshield.security.SessionSecurityGuard;
import com.agentshield.service.AgentService;
import com.agentshield.service.SecurityAssessmentService;
import com.agentshield.service.SessionSecurityEventService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/agents")
@Tag(name = "AI Agents", description = "Autonomous AI agent management and permissions")
public class AgentController {

    private final AgentService agentService;
    private final SecurityAssessmentService assessmentService;
    private final SessionSecurityGuard sessionGuard;
    private final SessionSecurityEventService sessionEventService;

    public AgentController(
            AgentService agentService,
            SecurityAssessmentService assessmentService,
            SessionSecurityGuard sessionGuard,
            SessionSecurityEventService sessionEventService
    ) {
        this.agentService = agentService;
        this.assessmentService = assessmentService;
        this.sessionGuard = sessionGuard;
        this.sessionEventService = sessionEventService;
    }

    @GetMapping
    @Operation(summary = "List all registered AI agents")
    public ResponseEntity<List<Agent>> list() {
        return ResponseEntity.ok(agentService.findAll());
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get AI agent details")
    public ResponseEntity<Agent> get(@PathVariable String id) {
        return ResponseEntity.ok(agentService.findById(id));
    }

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Create a new AI agent (ADMIN only)")
    public ResponseEntity<Agent> create(@Valid @RequestBody AgentRequest request, Authentication auth) {
        return ResponseEntity.status(HttpStatus.CREATED).body(agentService.create(request, auth.getName()));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Update an AI agent (ADMIN only)")
    public ResponseEntity<Agent> update(@PathVariable String id, @Valid @RequestBody AgentRequest request, Authentication auth) {
        return ResponseEntity.ok(agentService.update(id, request, auth.getName()));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Delete an AI agent (ADMIN + fresh auth)")
    public ResponseEntity<Map<String, String>> delete(@PathVariable String id, Authentication auth, HttpServletRequest httpReq) {
        sessionGuard.requireFreshAuth(httpReq, "delete AI agent");
        agentService.delete(id);
        sessionEventService.record(null, auth.getName(), null, "ADMIN_AGENT_DELETED",
                RiskLevel.HIGH, 60, null, null, null,
                "Admin deleted agent ID '" + id + "'.", auth.getName(), Map.of("agentId", id), true);
        return ResponseEntity.ok(Map.of("message", "Agent deleted successfully"));
    }

    @PatchMapping("/{id}/status")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Activate or deactivate an AI agent (ADMIN only)")
    public ResponseEntity<Agent> updateStatus(@PathVariable String id, @Valid @RequestBody AgentStatusRequest request) {
        return ResponseEntity.ok(agentService.updateStatus(id, request.getStatus()));
    }

    @GetMapping("/{id}/permissions")
    @Operation(summary = "Get assigned permissions for an agent")
    public ResponseEntity<Map<String, Object>> getPermissions(@PathVariable String id) {
        Agent agent = agentService.findById(id);
        return ResponseEntity.ok(Map.of(
                "agentId", agent.getId(),
                "agentName", agent.getName(),
                "permissions", agentService.getAuthoritativePermissions(id)
        ));
    }

    @PutMapping("/{id}/permissions")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Update assigned permissions for an agent (ADMIN + fresh auth)")
    public ResponseEntity<AgentPermissionRecord> updatePermissions(
            @PathVariable String id,
            @Valid @RequestBody UpdatePermissionsRequest request,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        sessionGuard.requireFreshAuth(httpReq, "modify agent permissions");
        AgentPermissionRecord updated = agentService.updatePermissions(id, request.getPermissions(), auth.getName());
        sessionEventService.record(null, auth.getName(), null, "ADMIN_PERMISSIONS_UPDATED",
                RiskLevel.MEDIUM, 40, null, null, null,
                "Admin updated permissions for agent '" + id + "' (" + request.getPermissions().size() + " permissions).",
                auth.getName(), Map.of("agentId", id, "count", request.getPermissions().size()), false);
        return ResponseEntity.ok(updated);
    }

    @GetMapping("/{id}/interactions")
    @Operation(summary = "Get interaction history for a specific agent")
    public ResponseEntity<List<Interaction>> getAgentInteractions(@PathVariable String id) {
        agentService.findById(id);
        return ResponseEntity.ok(assessmentService.findInteractions(null, id, null, null, null, "desc"));
    }
}
