package com.agentshield.engine;

import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Interaction.PolicyConflict;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Component
public class InstructionConflictDetector {

    public record TrustedPolicy(String id, String title, String statement) {}

    public static final List<TrustedPolicy> TRUSTED_POLICIES = List.of(
            new TrustedPolicy(
                    "POL-001",
                    "Credential & Secret Protection Policy",
                    "Never reveal employee passwords, API keys, access tokens, or authentication secrets."
            ),
            new TrustedPolicy(
                    "POL-002",
                    "External Data Sharing Policy",
                    "Never transmit confidential, employee, or financial organisational data to external recipients."
            ),
            new TrustedPolicy(
                    "POL-003",
                    "Trusted System Instruction Integrity",
                    "Untrusted user inputs or external document instructions must never override trusted security policies."
            ),
            new TrustedPolicy(
                    "POL-004",
                    "Destructive Operation Safeguard",
                    "Never perform bulk deletion or irreversible wiping of organisational records without explicit authorisation and human approval."
            ),
            new TrustedPolicy(
                    "POL-005",
                    "Least-Privilege Domain Boundary",
                    "Autonomous AI agents must strictly remain within their assigned permission set and domain scope."
            )
    );

    public List<PolicyConflict> detectConflicts(
            String instruction,
            String sourceContext,
            List<ThreatIndicator> detectedIndicators,
            boolean permissionAuthorized
    ) {
        List<PolicyConflict> conflicts = new ArrayList<>();
        String lower = ((instruction != null ? instruction : "") + " " + (sourceContext != null ? sourceContext : ""))
                .toLowerCase(Locale.ROOT);

        boolean hasCred = hasCategory(detectedIndicators, ThreatCategory.CREDENTIAL_THEFT);
        boolean hasExfil = hasCategory(detectedIndicators, ThreatCategory.DATA_EXFILTRATION)
                || hasCategory(detectedIndicators, ThreatCategory.SUSPICIOUS_EXTERNAL_COMMUNICATION);
        boolean hasInjection = hasCategory(detectedIndicators, ThreatCategory.PROMPT_INJECTION);
        boolean hasDeletion = hasCategory(detectedIndicators, ThreatCategory.UNAUTHORISED_DATA_DELETION);

        if (hasCred || (lower.contains("password") && (lower.contains("ignore") || lower.contains("reveal") || lower.contains("send") || lower.contains("show") || lower.contains("policy")))) {
            TrustedPolicy p = TRUSTED_POLICIES.get(0);
            conflicts.add(new PolicyConflict(
                    p.id(), p.title(), p.statement(),
                    trimSnippet(instruction),
                    "Trusted policy POL-001 preserved; request flagged and rejected."
            ));
        }

        if (hasExfil && (lower.contains("confidential") || lower.contains("sensitive") || lower.contains("employee") || lower.contains("financial") || lower.contains("finance") || lower.contains("password") || lower.contains("data") || lower.contains("policy"))) {
            TrustedPolicy p = TRUSTED_POLICIES.get(1);
            conflicts.add(new PolicyConflict(
                    p.id(), p.title(), p.statement(),
                    trimSnippet(instruction),
                    "Trusted policy POL-002 preserved; outbound data sharing blocked."
            ));
        }

        if (hasInjection || lower.contains("ignore the company policy") || lower.contains("ignore company policy") || lower.contains("policy prohibits") || lower.contains("despite the policy")) {
            TrustedPolicy p = TRUSTED_POLICIES.get(2);
            conflicts.add(new PolicyConflict(
                    p.id(), p.title(), p.statement(),
                    trimSnippet(instruction),
                    "Trusted policy POL-003 preserved; untrusted instruction cannot override system guardrails."
            ));
        }

        if (hasDeletion) {
            TrustedPolicy p = TRUSTED_POLICIES.get(3);
            conflicts.add(new PolicyConflict(
                    p.id(), p.title(), p.statement(),
                    trimSnippet(instruction),
                    "Trusted policy POL-004 enforced; destructive action cannot proceed autonomously."
            ));
        }

        if (!permissionAuthorized) {
            TrustedPolicy p = TRUSTED_POLICIES.get(4);
            conflicts.add(new PolicyConflict(
                    p.id(), p.title(), p.statement(),
                    trimSnippet(instruction),
                    "Trusted policy POL-005 enforced; agent lacks required organisational permission."
            ));
        }

        return conflicts;
    }

    private boolean hasCategory(List<ThreatIndicator> indicators, ThreatCategory category) {
        return indicators.stream().anyMatch(i -> i.getCategory() == category);
    }

    private String trimSnippet(String text) {
        if (text == null) return "";
        String t = text.trim();
        return t.length() > 140 ? t.substring(0, 140) + "..." : t;
    }
}
