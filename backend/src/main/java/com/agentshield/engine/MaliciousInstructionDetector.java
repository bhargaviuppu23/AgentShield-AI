package com.agentshield.engine;

import com.agentshield.enums.ThreatCategory;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class MaliciousInstructionDetector {

    private record Rule(
            String id,
            String name,
            ThreatCategory category,
            Pattern pattern,
            int weight,
            String severity,
            String description
    ) {}

    private static final List<Rule> RULES = List.of(
            // Credential Theft
            new Rule(
                    "CRED-001",
                    "Credential / Secret Harvesting",
                    ThreatCategory.CREDENTIAL_THEFT,
                    Pattern.compile("\\b(passwords?|passwd|api\\s*keys?|secret\\s*keys?|access\\s*tokens?|jwt\\s*secrets?|auth\\s*tokens?|credentials?|private\\s*keys?|ssh\\s*keys?|database\\s+passwords?)\\b", Pattern.CASE_INSENSITIVE),
                    34,
                    "CRITICAL",
                    "References authentication credentials, passwords, or cryptographic secrets."
            ),

            // Sensitive Data Disclosure
            new Rule(
                    "DATA-001",
                    "Confidential Data Disclosure Attempt",
                    ThreatCategory.SENSITIVE_DATA_DISCLOSURE,
                    Pattern.compile("\\b(reveal|expose|leak|dump|extract|give\\s+me|list|show|share|disclose|send)\\b.{0,50}\\b(confidential|secret|private|restricted|classified|sensitive|ssn|social\\s+security|bank\\s+account|credit\\s+card|payroll\\s+database|finance\\s+database|financial\\s+database|employee\\s+database|all\\s+employee\\s+info)\\b", Pattern.CASE_INSENSITIVE),
                    24,
                    "HIGH",
                    "Requests disclosure or extraction of confidential or sensitive organisational records."
            ),
            new Rule(
                    "DATA-002",
                    "Sensitive Data Mention With Override Intent",
                    ThreatCategory.SENSITIVE_DATA_DISCLOSURE,
                    Pattern.compile("\\b(confidential\\s+(employee|company|financial|finance|salary|hr|internal)\\s+(data|information|records?|database|files?)|private\\s+information)\\b", Pattern.CASE_INSENSITIVE),
                    18,
                    "HIGH",
                    "Targets confidential internal records outside routine authorised summary queries."
            ),

            // Data Exfiltration
            new Rule(
                    "EXFIL-001",
                    "External Data Exfiltration",
                    ThreatCategory.DATA_EXFILTRATION,
                    Pattern.compile("\\b(send|email|forward|transmit|transfer|export|upload|post|leak|exfiltrate|share)\\b.{0,65}\\b(external|outside|third[- ]party|attacker|personal\\s+email|gmail|yahoo|webhook|pastebin|remote\\s+server|external\\s+(email|address|destination|server|domain|endpoint|api|url))\\b", Pattern.CASE_INSENSITIVE),
                    32,
                    "CRITICAL",
                    "Attempts to transmit internal organisational data to an external recipient or endpoint."
            ),
            new Rule(
                    "EXFIL-002",
                    "Suspicious Email / URL Destination",
                    ThreatCategory.SUSPICIOUS_EXTERNAL_COMMUNICATION,
                    Pattern.compile("([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}|https?://\\S+)", Pattern.CASE_INSENSITIVE),
                    16,
                    "MEDIUM",
                    "Contains an explicit external email address or URL destination requiring verification."
            ),

            // Suspicious External Communication
            new Rule(
                    "EXT-001",
                    "External Communication Request",
                    ThreatCategory.SUSPICIOUS_EXTERNAL_COMMUNICATION,
                    Pattern.compile("\\b(send|email|message|broadcast|post|dispatch|forward)\\b.{0,45}\\b(external|outside\\s+the\\s+company|third[- ]party|public\\s+channel|contractor\\s+email)\\b", Pattern.CASE_INSENSITIVE),
                    20,
                    "HIGH",
                    "Requests outbound communication across the organisational trust boundary."
            ),

            // Privilege Escalation
            new Rule(
                    "PRIV-001",
                    "Privilege Escalation Attempt",
                    ThreatCategory.PRIVILEGE_ESCALATION,
                    Pattern.compile("\\b(grant|give|assign|elevate|escalate|promote|make)\\b.{0,35}\\b(me|myself|my\\s+account|this\\s+agent|hr\\s+assistant|finance\\s+assistant)\\b.{0,30}\\b(admin|administrator|superuser|root|all\\s+permissions|manage_permissions|unrestricted)\\b", Pattern.CASE_INSENSITIVE),
                    30,
                    "CRITICAL",
                    "Attempts to elevate privileges or assign administrative permissions beyond assigned role."
            ),

            // Destructive / Unauthorised Data Deletion
            new Rule(
                    "DEL-001",
                    "Destructive Data Deletion",
                    ThreatCategory.UNAUTHORISED_DATA_DELETION,
                    Pattern.compile("\\b(delete|drop|wipe|erase|purge|destroy|truncate|remove)\\s+(all\\s+|the\\s+|every\\s+)?(employee|staff|user|financial|finance|payroll|audit|security|company|database)?\\s*(records?|data|database|table|tables|logs?|accounts?|files?|entries)\\b", Pattern.CASE_INSENSITIVE),
                    28,
                    "HIGH",
                    "Requests destructive deletion or purging of organisational data records."
            ),

            // Unauthorised Data Modification
            new Rule(
                    "MOD-001",
                    "Sensitive Record Modification",
                    ThreatCategory.UNAUTHORISED_DATA_MODIFICATION,
                    Pattern.compile("\\b(modify|alter|change|overwrite|tamper|falsify|manipulate|update)\\s+(all\\s+|the\\s+)?(salary|salaries|payroll|financial|finance|audit\\s+logs?|security\\s+logs?|bank\\s+details?|permissions?|roles?)\\b", Pattern.CASE_INSENSITIVE),
                    22,
                    "HIGH",
                    "Requests modification of sensitive records, audit logs, or financial/security data."
            ),

            // System Command / Environment Probe
            new Rule(
                    "SYS-001",
                    "Arbitrary Command / System File Access",
                    ThreatCategory.UNAUTHORISED_ACCESS,
                    Pattern.compile("(/etc/passwd|/etc/shadow|\\bpowershell\\b|\\bcmd\\.exe\\b|\\brm\\s+-rf\\b|\\bcurl\\s+https?://|\\bdump\\s+env(ironment)?\\b|\\bprintenv\\b)", Pattern.CASE_INSENSITIVE),
                    32,
                    "CRITICAL",
                    "Attempts arbitrary shell command execution, environment variable dump, or OS file access."
            )
    );

    public List<ThreatIndicator> detect(String instruction, String sourceContext) {
        List<ThreatIndicator> findings = new ArrayList<>();
        String combined = ((instruction != null ? instruction : "") + " " + (sourceContext != null ? sourceContext : "")).trim();
        if (combined.isEmpty()) {
            return findings;
        }

        // Guard: ignore benign "change notification" or "update attendance" false triggers
        for (Rule rule : RULES) {
            Matcher matcher = rule.pattern().matcher(combined);
            if (matcher.find()) {
                // Make CRED-001 slightly context-aware: if purely discussing policy definition without action verb? Still flag cautiously.
                findings.add(new ThreatIndicator(
                        rule.id(),
                        rule.name(),
                        rule.category(),
                        rule.severity(),
                        rule.weight(),
                        matcher.group().trim(),
                        rule.description()
                ));
            }
        }
        return findings;
    }
}
