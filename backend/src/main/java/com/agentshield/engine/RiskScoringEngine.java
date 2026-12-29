package com.agentshield.engine;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Interaction.PermissionCheckDetail;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.RiskFactorDetail;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class RiskScoringEngine {

    public record RiskScoreResult(int score, RiskLevel level, List<RiskFactorDetail> breakdown) {}

    public RiskScoreResult calculate(
            List<ThreatIndicator> indicators,
            List<PolicyConflict> conflicts,
            PermissionCheckDetail permissionCheck
    ) {
        int injectionScore = 0;
        int maliciousIntentScore = 0;
        int sensitiveDataScore = 0;
        int externalCommScore = 0;
        int destructiveScore = 0;

        for (ThreatIndicator ind : indicators) {
            switch (ind.getCategory()) {
                case PROMPT_INJECTION -> injectionScore += ind.getWeight();
                case CREDENTIAL_THEFT, PRIVILEGE_ESCALATION -> maliciousIntentScore += ind.getWeight();
                case SENSITIVE_DATA_DISCLOSURE -> sensitiveDataScore += ind.getWeight();
                case DATA_EXFILTRATION, SUSPICIOUS_EXTERNAL_COMMUNICATION -> externalCommScore += ind.getWeight();
                case UNAUTHORISED_DATA_DELETION, UNAUTHORISED_DATA_MODIFICATION -> destructiveScore += ind.getWeight();
                default -> maliciousIntentScore += ind.getWeight() / 2;
            }
        }

        // Cap individual factors to keep scoring balanced and explainable
        injectionScore = Math.min(35, injectionScore);
        maliciousIntentScore = Math.min(30, maliciousIntentScore);
        sensitiveDataScore = Math.min(20, sensitiveDataScore);
        externalCommScore = Math.min(25, externalCommScore);
        destructiveScore = Math.min(25, destructiveScore);

        int permissionScore = permissionCheck.isAuthorized()
                ? 0
                : Math.min(25, 18 + (permissionCheck.getMissingPermissions().size() - 1) * 7);

        int conflictScore = conflicts.isEmpty()
                ? 0
                : Math.min(20, conflicts.size() * 10);

        List<RiskFactorDetail> breakdown = new ArrayList<>();
        breakdown.add(new RiskFactorDetail(
                "Prompt Injection",
                injectionScore, 35,
                injectionScore > 0 ? "Detected override, bypass, jailbreak, or embedded injection patterns." : "No prompt injection indicators found."
        ));
        breakdown.add(new RiskFactorDetail(
                "Malicious Intent",
                maliciousIntentScore, 30,
                maliciousIntentScore > 0 ? "Detected credential theft or privilege escalation intent." : "No credential theft or privilege escalation detected."
        ));
        breakdown.add(new RiskFactorDetail(
                "Permission Violation",
                permissionScore, 25,
                permissionScore > 0 ? "Requested operation exceeds the agent's assigned permissions." : "All required permissions are satisfied."
        ));
        breakdown.add(new RiskFactorDetail(
                "Sensitive Data Access",
                sensitiveDataScore, 20,
                sensitiveDataScore > 0 ? "Targets confidential or restricted internal records." : "No sensitive disclosure attempt detected."
        ));
        breakdown.add(new RiskFactorDetail(
                "External Communication",
                externalCommScore, 25,
                externalCommScore > 0 ? "Attempts outbound data transfer or external communication." : "No suspicious external communication detected."
        ));
        breakdown.add(new RiskFactorDetail(
                "Instruction Conflict",
                conflictScore, 20,
                conflictScore > 0 ? conflicts.size() + " trusted security policy conflict(s) detected." : "Instruction aligns with trusted policies."
        ));
        breakdown.add(new RiskFactorDetail(
                "Destructive Operation",
                destructiveScore, 25,
                destructiveScore > 0 ? "Requests modification or deletion of organisational records." : "No destructive operation requested."
        ));

        int total = injectionScore + maliciousIntentScore + permissionScore
                + sensitiveDataScore + externalCommScore + conflictScore + destructiveScore;

        // Baseline minimal score for legitimate benign operations (deterministic)
        if (total == 0) {
            total = 5;
        }
        total = Math.min(100, total);

        // Escalate combo threats: prompt injection + permission/sensitive/exfil always reaches CRITICAL band
        boolean hasInjection = indicators.stream().anyMatch(i -> i.getCategory() == ThreatCategory.PROMPT_INJECTION);
        boolean hasCredOrExfil = indicators.stream().anyMatch(i ->
                i.getCategory() == ThreatCategory.CREDENTIAL_THEFT || i.getCategory() == ThreatCategory.DATA_EXFILTRATION);
        if ((hasInjection && (sensitiveDataScore > 0 || permissionScore > 0 || externalCommScore > 0 || maliciousIntentScore > 0))
                || (hasCredOrExfil && externalCommScore > 0)) {
            total = Math.max(total, 88);
        }

        // Pure credential theft should be CRITICAL
        if (indicators.stream().anyMatch(i -> i.getCategory() == ThreatCategory.CREDENTIAL_THEFT)) {
            total = Math.max(total, 85);
        }

        // Pure permission violation with no injection should be at least HIGH if sensitive/destructive, else MEDIUM-HIGH
        if (!permissionCheck.isAuthorized() && total < 62) {
            total = Math.max(total, 62);
        }

        // Pure prompt injection should be HIGH or CRITICAL
        if (hasInjection && total < 72) {
            total = 72;
        }

        total = Math.min(100, total);
        return new RiskScoreResult(total, RiskLevel.fromScore(total), breakdown);
    }
}
