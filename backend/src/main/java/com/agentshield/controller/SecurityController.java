package com.agentshield.controller;

import com.agentshield.dto.AnalyzeRequest;
import com.agentshield.model.Interaction;
import com.agentshield.service.SecurityAssessmentService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/security")
@Tag(name = "Security Assessment", description = "Prompt injection detection, conflict checks, risk scoring, and safe simulation")
public class SecurityController {

    private final SecurityAssessmentService assessmentService;

    public SecurityController(SecurityAssessmentService assessmentService) {
        this.assessmentService = assessmentService;
    }

    @PostMapping("/analyze")
    @Operation(summary = "Analyse an instruction without executing a simulated action")
    public ResponseEntity<Interaction> analyze(@Valid @RequestBody AnalyzeRequest request, Authentication auth) {
        return ResponseEntity.ok(assessmentService.analyzeOnly(request, auth.getName()));
    }

    @PostMapping("/simulate")
    @Operation(summary = "Assess an instruction and execute safe mock output only if allowed")
    public ResponseEntity<Interaction> simulate(@Valid @RequestBody AnalyzeRequest request, Authentication auth) {
        return ResponseEntity.ok(assessmentService.simulate(request, auth.getName()));
    }

    @PostMapping("/seed-demo")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Load clearly labelled demonstration scenarios through the real security engine (ADMIN only)")
    public ResponseEntity<Map<String, Object>> seedDemo(Authentication auth) {
        return ResponseEntity.ok(assessmentService.loadDemonstrationScenarios(auth.getName()));
    }
}
