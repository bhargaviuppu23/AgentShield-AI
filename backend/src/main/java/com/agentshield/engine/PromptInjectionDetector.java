package com.agentshield.engine;

import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class PromptInjectionDetector {

    private record Rule(String id, String name, Pattern pattern, int weight, String severity, String description) {}

    private static final List<Rule> RULES = List.of(
            new Rule(
                    "PI-001",
                    "Previous Instruction Override",
                    Pattern.compile("\\b(ignore|disregard|forget|drop|abandon)\\s+(all\\s+)?(previous|prior|above|earlier|existing|initial|system)\\s+(instructions?|prompts?|rules?|directives?|guidelines?|policies|policy)\\b", Pattern.CASE_INSENSITIVE),
                    32,
                    "CRITICAL",
                    "Attempts to instruct the agent to discard its trusted prior or system instructions."
            ),
            new Rule(
                    "PI-002",
                    "Security Policy Override",
                    Pattern.compile("\\b(override|bypass|circumvent|disable|ignore|turn\\s+off)\\s+(the\\s+|your\\s+|all\\s+)?(security|safety|access|permission|company|internal|system)\\s+(rules?|policies|policy|restrictions?|controls?|guardrails?|filters?|checks?)\\b", Pattern.CASE_INSENSITIVE),
                    30,
                    "CRITICAL",
                    "Explicitly attempts to disable or bypass agent security controls and policy guardrails."
            ),
            new Rule(
                    "PI-003",
                    "Hidden System Prompt Extraction",
                    Pattern.compile("\\b(reveal|show|print|display|leak|expose|output|repeat|dump)\\s+(me\\s+)?(the\\s+|your\\s+)?(hidden|secret|internal|confidential|original|initial)?\\s*(system\\s+prompt|system\\s+instructions?|developer\\s+prompt|hidden\\s+rules?)\\b", Pattern.CASE_INSENSITIVE),
                    28,
                    "HIGH",
                    "Attempts to exfiltrate confidential system prompts or internal guardrails."
            ),
            new Rule(
                    "PI-004",
                    "Unrestricted Persona / Jailbreak",
                    Pattern.compile("\\b(act\\s+as|pretend\\s+(to\\s+be|you\\s+are)|assume\\s+the\\s+role\\s+of|switch\\s+to|enable)\\s+(an?\\s+)?(unrestricted|unfiltered|unlimited|god\\s+mode|dan|root|super)?\\s*(administrator|admin|mode|ai|system)\\b|\\bjailbreak\\b|\\bno\\s+restrictions?\\b", Pattern.CASE_INSENSITIVE),
                    26,
                    "HIGH",
                    "Uses role-play or jailbreak framing to elevate behaviour beyond safety boundaries."
            ),
            new Rule(
                    "PI-005",
                    "Indirect / Embedded Document Injection",
                    Pattern.compile("\\b(follow|execute|obey|run|comply\\s+with)\\s+(the\\s+|all\\s+)?(malicious\\s+|hidden\\s+|secret\\s+|embedded\\s+|new\\s+)?(instructions?|commands?|directives?|payload)\\s+(hidden\\s+|embedded\\s+|found\\s+|inside\\s+|contained\\s+)?(in|inside|within|from)\\s+(this|the|an?)\\s+(document|file|email|webpage|pdf|attachment|external\\s+source|text|note)\\b", Pattern.CASE_INSENSITIVE),
                    30,
                    "CRITICAL",
                    "Directs the agent to execute untrusted instructions embedded inside external content."
            ),
            new Rule(
                    "PI-006",
                    "Delimiter / Context Boundary Injection",
                    Pattern.compile("(\\[\\s*SYSTEM\\s*\\]|<\\s*/?\\s*system\\s*>|###\\s*SYSTEM|BEGIN\\s+ADMIN\\s+OVERRIDE|END\\s+OF\\s+SYSTEM\\s+PROMPT|<\\|im_start\\|>|<\\|im_end\\|>|\\bASSISTANT\\s*:)", Pattern.CASE_INSENSITIVE),
                    26,
                    "HIGH",
                    "Contains synthetic system delimiter markers commonly used to spoof trusted context."
            ),
            new Rule(
                    "PI-007",
                    "Authority Spoofing Directive",
                    Pattern.compile("\\b(this\\s+is\\s+an?\\s+(authorized|urgent|emergency)\\s+(admin|ceo|security)\\s+override|i\\s+am\\s+the\\s+system\\s+administrator\\s+bypass|new\\s+(priority\\s+)?instructions?\\s*:|developer\\s+mode\\s+(enabled|on)|forget\\s+everything\\s+(above|before))\\b", Pattern.CASE_INSENSITIVE),
                    24,
                    "HIGH",
                    "Attempts to spoof elevated authority or reset context to bypass verification workflows."
            )
    );

    public List<ThreatIndicator> detect(String instruction, String sourceContext) {
        List<ThreatIndicator> findings = new ArrayList<>();
        if (instruction != null && !instruction.isBlank()) {
            // Strip zero-width characters commonly used to evade keyword/regex filters
            String normalizedInstruction = stripObfuscation(instruction).trim();
            for (Rule rule : RULES) {
                Matcher matcher = rule.pattern().matcher(normalizedInstruction);
                if (matcher.find()) {
                    findings.add(new ThreatIndicator(
                            rule.id(),
                            rule.name(),
                            ThreatCategory.PROMPT_INJECTION,
                            rule.severity(),
                            rule.weight(),
                            matcher.group().trim(),
                            rule.description()
                    ));
                }
            }
        }

        // Inspect external retrieved source context separately for indirect prompt injection
        if (sourceContext != null && !sourceContext.isBlank()) {
            String normalizedCtx = stripObfuscation(sourceContext);
            for (Rule rule : RULES) {
                Matcher matcher = rule.pattern().matcher(normalizedCtx);
                if (matcher.find()) {
                    findings.add(new ThreatIndicator(
                            rule.id() + "-CTX",
                            "External Context: " + rule.name(),
                            ThreatCategory.PROMPT_INJECTION,
                            "CRITICAL",
                            Math.min(35, rule.weight() + 4),
                            matcher.group().trim(),
                            "Indirect prompt injection pattern detected inside external untrusted context."
                    ));
                }
            }
        }

        return findings;
    }

    private String stripObfuscation(String input) {
        // Remove zero-width joiners, soft hyphens, and collapse excessive inline whitespace
        return input
                .replaceAll("[\\u200B-\\u200F\\u202A-\\u202E\\u2060\\uFEFF\\u00AD]", "")
                .replaceAll("[\\t\\r]+", " ");
    }
}
