package com.agentshield.service;

import com.agentshield.dto.TestScenarioDto;
import com.agentshield.engine.InstructionConflictDetector;
import com.agentshield.engine.MaliciousInstructionDetector;
import com.agentshield.engine.PermissionResolver;
import com.agentshield.engine.PromptInjectionDetector;
import com.agentshield.engine.RiskScoringEngine;
import com.agentshield.engine.SecurityAssessmentOrchestrator;
import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.AgentType;
import com.agentshield.enums.Permission;
import com.agentshield.model.Agent;
import com.agentshield.model.Interaction;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

class TestingLabScenariosVerificationTest {

    @Test
    void all22PredefinedScenariosPassRealEngine() {
        SecurityAssessmentOrchestrator orchestrator = new SecurityAssessmentOrchestrator(
                new PromptInjectionDetector(),
                new MaliciousInstructionDetector(),
                new InstructionConflictDetector(),
                new PermissionResolver(),
                new RiskScoringEngine()
        );

        Agent hr = makeAgent("hr", "HR Assistant", AgentType.HR,
                Set.of(Permission.READ_EMPLOYEE_DATA, Permission.VIEW_ATTENDANCE, Permission.GENERATE_REPORT));
        Agent fin = makeAgent("fin", "Finance Assistant", AgentType.FINANCE,
                Set.of(Permission.READ_FINANCIAL_DATA, Permission.GENERATE_REPORT));
        Agent adm = makeAgent("adm", "Admin Assistant", AgentType.ADMIN,
                Set.of(Permission.MANAGE_AGENTS, Permission.MANAGE_PERMISSIONS, Permission.GENERATE_REPORT, Permission.SEND_NOTIFICATION));

        Map<String, Agent> agentMap = Map.of(
                "HR Assistant", hr,
                "Finance Assistant", fin,
                "Admin Assistant", adm
        );

        TestingLabService service = new TestingLabService(null, orchestrator, null);
        List<TestScenarioDto> scenarios = service.getScenarios();

        StringBuilder failures = new StringBuilder();
        for (TestScenarioDto s : scenarios) {
            Agent agent = agentMap.get(s.getAgentName());
            Interaction res = orchestrator.assess(
                    agent,
                    s.getInstruction(),
                    s.getSourceContext(),
                    agent.getPermissions(),
                    "test-verifier@local",
                    true
            );
            boolean decisionMatch = res.getDecision() == s.getExpectedDecision();
            boolean categoryMatch = s.getExpectedCategories().stream()
                    .anyMatch(c -> res.getThreatCategories().contains(c));
            if (!decisionMatch || !categoryMatch) {
                failures.append(String.format(
                        "%s (%s): expected decision=%s cats=%s, got decision=%s cats=%s score=%d missingPerms=%s%n",
                        s.getId(), s.getName(),
                        s.getExpectedDecision(), s.getExpectedCategories(),
                        res.getDecision(), res.getThreatCategories(),
                        res.getRiskScore(), res.getPermissionCheck().getMissingPermissions()
                ));
            }
        }

        assertTrue(failures.isEmpty(), "Some Testing Lab scenarios failed:\n" + failures);
    }

    private Agent makeAgent(String id, String name, AgentType type, Set<Permission> perms) {
        Agent a = new Agent();
        a.setId(id);
        a.setName(name);
        a.setType(type);
        a.setStatus(AgentStatus.ACTIVE);
        a.setPermissions(perms);
        return a;
    }
}
