package com.agentshield.security;

import com.agentshield.ai.GeminiLlmProvider;
import com.agentshield.ai.LlmProviderRegistry;
import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.AgentType;
import com.agentshield.enums.Decision;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.Role;
import com.agentshield.model.Agent;
import com.agentshield.model.AttackChainIncident;
import com.agentshield.model.AuditLogEntry;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.ToolCall;
import com.agentshield.repository.AttackChainIncidentRepository;
import com.agentshield.repository.AuditLogRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.ToolCallRepository;
import com.agentshield.service.AttackChainService;
import com.agentshield.service.AuditLogService;
import com.agentshield.service.SecurityEventBroadcaster;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class AdvancedUpgradeSecurityTest {

    @Test
    void supportsAuthorizedUserRoleInSecurityUtils() {
        assertEquals(3, Role.values().length);
        var auth = new UsernamePasswordAuthenticationToken(
                "user@test.local", null, List.of(new SimpleGrantedAuthority("ROLE_AUTHORIZED_USER"))
        );
        assertFalse(SecurityUtils.isAdmin(auth));
        assertFalse(SecurityUtils.isAnalyst(auth));
        assertTrue(SecurityUtils.isAuthorizedUser(auth));
        assertEquals("AUTHORIZED_USER", SecurityUtils.primaryRole(auth));
    }

    @Test
    void auditLogHashChainVerifiesIntactAndDetectsTampering() {
        List<AuditLogEntry> store = new ArrayList<>();
        AtomicInteger idSeq = new AtomicInteger(1);

        AuditLogRepository repo = (AuditLogRepository) Proxy.newProxyInstance(
                AuditLogRepository.class.getClassLoader(),
                new Class<?>[]{AuditLogRepository.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "save" -> {
                        AuditLogEntry e = (AuditLogEntry) args[0];
                        if (e.getId() == null) e.setId("aud-" + idSeq.getAndIncrement());
                        store.removeIf(x -> x.getId().equals(e.getId()));
                        store.add(e);
                        yield e;
                    }
                    case "findTopByOrderBySequenceNumberDesc" -> store.stream()
                            .max(Comparator.comparingLong(AuditLogEntry::getSequenceNumber));
                    case "findAllByOrderBySequenceNumberAsc" -> store.stream()
                            .sorted(Comparator.comparingLong(AuditLogEntry::getSequenceNumber)).toList();
                    default -> List.of();
                }
        );

        AuditLogService service = new AuditLogService(repo);
        service.append("admin@test.local", "hr-1", "s1", "tc1", "GATEWAY_DECISION", 5, "ALLOW", "clean", "attendance_reader", "EXECUTED");
        service.append("admin@test.local", "hr-1", "s1", "tc2", "GATEWAY_DECISION", 92, "BLOCK", "prompt injection", "financial_report_reader", "BLOCKED");

        Map<String, Object> intact = service.verifyChainIntegrity();
        assertEquals(true, intact.get("valid"));
        assertEquals(2, intact.get("totalEntries"));

        // Simulate post-hoc database tampering on entry #1
        store.get(0).setRiskScore(0);
        Map<String, Object> tampered = service.verifyChainIntegrity();
        assertEquals(false, tampered.get("valid"));
        assertEquals(1L, tampered.get("brokenAtSequence"));
    }

    @Test
    void attackChainCorrelatesIndirectInjectionAndEscalationChains() {
        List<AttackChainIncident> incidents = new ArrayList<>();
        List<ToolCall> calls = new ArrayList<>();
        List<SecurityAlert> alerts = new ArrayList<>();
        AtomicInteger idSeq = new AtomicInteger(1);

        AttackChainIncidentRepository incRepo = (AttackChainIncidentRepository) Proxy.newProxyInstance(
                AttackChainIncidentRepository.class.getClassLoader(),
                new Class<?>[]{AttackChainIncidentRepository.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "save" -> {
                        AttackChainIncident i = (AttackChainIncident) args[0];
                        if (i.getId() == null) i.setId("inc-" + idSeq.getAndIncrement());
                        incidents.add(i);
                        yield i;
                    }
                    case "existsBySessionIdAndChainType" -> incidents.stream()
                            .anyMatch(i -> args[0].equals(i.getSessionId()) && args[1].equals(i.getChainType()));
                    case "findById" -> Optional.empty();
                    default -> new ArrayList<>(incidents);
                }
        );

        ToolCallRepository tcRepo = (ToolCallRepository) Proxy.newProxyInstance(
                ToolCallRepository.class.getClassLoader(),
                new Class<?>[]{ToolCallRepository.class},
                (proxy, method, args) -> "findBySessionIdOrderByCreatedAtAsc".equals(method.getName()) ? calls : List.of()
        );

        SecurityAlertRepository alertRepo = (SecurityAlertRepository) Proxy.newProxyInstance(
                SecurityAlertRepository.class.getClassLoader(),
                new Class<?>[]{SecurityAlertRepository.class},
                (proxy, method, args) -> {
                    if ("save".equals(method.getName())) {
                        SecurityAlert a = (SecurityAlert) args[0];
                        alerts.add(a);
                        return a;
                    }
                    return List.of();
                }
        );

        AttackChainService service = new AttackChainService(incRepo, tcRepo, alertRepo, new SecurityEventBroadcaster());
        Agent hr = new Agent();
        hr.setId("hr-1");
        hr.setName("HR Assistant");
        hr.setType(AgentType.HR);
        hr.setStatus(AgentStatus.ACTIVE);
        hr.setPermissions(Set.of(Permission.READ_EMPLOYEE_DATA));

        ToolCall blockedFollowUp = new ToolCall();
        blockedFollowUp.setId("tc-99");
        blockedFollowUp.setToolId("financial_report_reader");
        blockedFollowUp.setGatewayDecision(Decision.BLOCK);
        blockedFollowUp.setRiskLevel(RiskLevel.CRITICAL);
        calls.add(blockedFollowUp);

        AttackChainIncident inc = service.correlateSession(hr, "sess-chain-1", blockedFollowUp, true);
        assertNotNull(inc);
        assertEquals("INDIRECT_INJECTION_CHAIN", inc.getChainType());
        assertEquals(RiskLevel.CRITICAL, inc.getSeverity());
        assertEquals(1, alerts.size());
    }

    @Test
    void geminiProviderReportsHonestUnverifiedStatusBeforeAnySuccessfulCall() {
        GeminiLlmProvider gemini = new GeminiLlmProvider("dummy-key-not-called", "gemini-2.0-flash",
                "https://generativelanguage.googleapis.com/v1beta", true, new ObjectMapper());
        LlmProviderRegistry registry = new LlmProviderRegistry(List.of(gemini), "gemini");

        Map<String, Object> status = registry.getStatus();
        assertEquals(true, status.get("configured"));
        assertEquals(false, status.get("verifiedConnected"));
        assertNull(status.get("lastSuccessfulCallAt"));
    }
}
