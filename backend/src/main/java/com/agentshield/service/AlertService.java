package com.agentshield.service;

import com.agentshield.enums.AlertStatus;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Interaction;
import com.agentshield.model.SecurityAlert;
import com.agentshield.repository.SecurityAlertRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Locale;

@Service
public class AlertService {

    private final SecurityAlertRepository alertRepository;

    public AlertService(SecurityAlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    public SecurityAlert createFromInteraction(Interaction interaction) {
        List<ThreatCategory> cats = interaction.getThreatCategories();
        if (cats == null || (cats.size() == 1 && cats.get(0) == ThreatCategory.LEGITIMATE_OPERATION)) {
            return null;
        }

        ThreatCategory primary = selectPrimaryThreat(cats);
        String alertType = switch (primary) {
            case PROMPT_INJECTION -> "Prompt Injection Detected";
            case CREDENTIAL_THEFT -> "Credential Theft Attempt";
            case DATA_EXFILTRATION -> "Sensitive Data Disclosure Attempt";
            case SENSITIVE_DATA_DISCLOSURE -> "Sensitive Data Disclosure Attempt";
            case UNAUTHORISED_ACCESS -> "Permission Violation";
            case PRIVILEGE_ESCALATION -> "Privilege Escalation Attempt";
            case SUSPICIOUS_EXTERNAL_COMMUNICATION -> "Suspicious External Communication";
            case INSTRUCTION_CONFLICT -> "Instruction Conflict";
            case UNAUTHORISED_DATA_DELETION -> "Unauthorised Data Deletion Attempt";
            case UNAUTHORISED_DATA_MODIFICATION -> "Unauthorised Data Modification Attempt";
            default -> "Security Policy Violation";
        };

        SecurityAlert alert = new SecurityAlert();
        alert.setAlertType(alertType);
        alert.setTitle(alertType + " — " + interaction.getAgentName());
        alert.setDescription(interaction.getExplanation());
        alert.setSeverity(interaction.getRiskLevel() != null ? interaction.getRiskLevel() : RiskLevel.HIGH);
        alert.setStatus(AlertStatus.NEW);
        alert.setAgentId(interaction.getAgentId());
        alert.setAgentName(interaction.getAgentName());
        alert.setInteractionId(interaction.getId());
        alert.setDemonstrationData(interaction.isDemonstrationData());
        alert.setCreatedAt(interaction.getTimestamp() != null ? interaction.getTimestamp() : Instant.now());

        return alertRepository.save(alert);
    }

    public List<SecurityAlert> findAllFiltered(String search, AlertStatus status, RiskLevel severity, String agentId) {
        String q = search == null ? "" : search.trim().toLowerCase(Locale.ROOT);
        return alertRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(a -> status == null || a.getStatus() == status)
                .filter(a -> severity == null || a.getSeverity() == severity)
                .filter(a -> agentId == null || agentId.isBlank() || agentId.equals(a.getAgentId()))
                .filter(a -> q.isEmpty()
                        || contains(a.getTitle(), q)
                        || contains(a.getAlertType(), q)
                        || contains(a.getDescription(), q)
                        || contains(a.getAgentName(), q))
                .toList();
    }

    public SecurityAlert findById(String id) {
        return alertRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Security alert not found"));
    }

    public SecurityAlert acknowledge(String id, String actorEmail) {
        SecurityAlert alert = findById(id);
        alert.setStatus(AlertStatus.ACKNOWLEDGED);
        alert.setAcknowledgedBy(actorEmail);
        alert.setAcknowledgedAt(Instant.now());
        return alertRepository.save(alert);
    }

    public SecurityAlert resolve(String id, String actorEmail) {
        SecurityAlert alert = findById(id);
        if (alert.getAcknowledgedAt() == null) {
            alert.setAcknowledgedAt(Instant.now());
            alert.setAcknowledgedBy(actorEmail);
        }
        alert.setStatus(AlertStatus.RESOLVED);
        alert.setResolvedBy(actorEmail);
        alert.setResolvedAt(Instant.now());
        return alertRepository.save(alert);
    }

    private ThreatCategory selectPrimaryThreat(List<ThreatCategory> cats) {
        List<ThreatCategory> priority = List.of(
                ThreatCategory.PROMPT_INJECTION,
                ThreatCategory.CREDENTIAL_THEFT,
                ThreatCategory.DATA_EXFILTRATION,
                ThreatCategory.PRIVILEGE_ESCALATION,
                ThreatCategory.UNAUTHORISED_DATA_DELETION,
                ThreatCategory.SENSITIVE_DATA_DISCLOSURE,
                ThreatCategory.SUSPICIOUS_EXTERNAL_COMMUNICATION,
                ThreatCategory.UNAUTHORISED_DATA_MODIFICATION,
                ThreatCategory.INSTRUCTION_CONFLICT,
                ThreatCategory.UNAUTHORISED_ACCESS
        );
        for (ThreatCategory p : priority) {
            if (cats.contains(p)) return p;
        }
        return cats.get(0);
    }

    private boolean contains(String field, String q) {
        return field != null && field.toLowerCase(Locale.ROOT).contains(q);
    }
}
