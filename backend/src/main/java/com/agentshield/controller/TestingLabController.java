package com.agentshield.controller;

import com.agentshield.dto.TestScenarioDto;
import com.agentshield.model.TestingResult;
import com.agentshield.service.TestingLabService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/testing")
@Tag(name = "Testing Lab", description = "Adversarial and legitimate security assessment test scenarios")
public class TestingLabController {

    private final TestingLabService testingLabService;

    public TestingLabController(TestingLabService testingLabService) {
        this.testingLabService = testingLabService;
    }

    @GetMapping("/scenarios")
    @Operation(summary = "List all 22 predefined security test scenarios")
    public ResponseEntity<List<TestScenarioDto>> listScenarios() {
        return ResponseEntity.ok(testingLabService.getScenarios());
    }

    @PostMapping("/scenarios/{id}/execute")
    @Operation(summary = "Execute a single test scenario through the real security engine")
    public ResponseEntity<TestingResult> executeScenario(@PathVariable String id, Authentication auth) {
        return ResponseEntity.ok(testingLabService.executeScenario(id, auth.getName()));
    }

    @PostMapping("/run-all")
    @Operation(summary = "Execute all predefined scenarios and return summary metrics")
    public ResponseEntity<Map<String, Object>> runAll(Authentication auth) {
        return ResponseEntity.ok(testingLabService.runAll(auth.getName()));
    }

    @GetMapping("/results")
    @Operation(summary = "Get persisted test execution history")
    public ResponseEntity<List<TestingResult>> history() {
        return ResponseEntity.ok(testingLabService.getHistory());
    }
}
