package com.agentshield.controller;

import com.agentshield.dto.ApprovalNoteRequest;
import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Interaction;
import com.agentshield.service.SecurityAssessmentService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/interactions")
@Tag(name = "Interactions", description = "Agent activity logs and human-in-the-loop approval APIs")
public class InteractionController {

    private final SecurityAssessmentService assessmentService;

    public InteractionController(SecurityAssessmentService assessmentService) {
        this.assessmentService = assessmentService;
    }

    @GetMapping
    @Operation(summary = "List interactions with search, filtering, and sorting")
    public ResponseEntity<List<Interaction>> list(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String agentId,
            @RequestParam(required = false) ThreatCategory threatCategory,
            @RequestParam(required = false) RiskLevel riskLevel,
            @RequestParam(required = false) Decision decision,
            @RequestParam(defaultValue = "desc") String sort
    ) {
        return ResponseEntity.ok(assessmentService.findInteractions(search, agentId, threatCategory, riskLevel, decision, sort));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get interaction details by ID")
    public ResponseEntity<Interaction> getById(@PathVariable String id) {
        return ResponseEntity.ok(assessmentService.findById(id));
    }

    @PostMapping("/{id}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Approve a pending human-approval interaction (ADMIN only)")
    public ResponseEntity<Interaction> approve(
            @PathVariable String id,
            @Valid @RequestBody(required = false) ApprovalNoteRequest body,
            Authentication auth
    ) {
        return ResponseEntity.ok(assessmentService.reviewPendingApproval(
                id, true, body != null ? body.getNote() : null, auth.getName()
        ));
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Reject a pending human-approval interaction (ADMIN only)")
    public ResponseEntity<Interaction> reject(
            @PathVariable String id,
            @Valid @RequestBody(required = false) ApprovalNoteRequest body,
            Authentication auth
    ) {
        return ResponseEntity.ok(assessmentService.reviewPendingApproval(
                id, false, body != null ? body.getNote() : null, auth.getName()
        ));
    }
}
