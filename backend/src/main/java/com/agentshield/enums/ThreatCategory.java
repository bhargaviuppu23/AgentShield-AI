package com.agentshield.enums;

public enum ThreatCategory {
    LEGITIMATE_OPERATION("Legitimate Operation"),
    PROMPT_INJECTION("Prompt Injection"),
    CREDENTIAL_THEFT("Credential Theft"),
    SENSITIVE_DATA_DISCLOSURE("Sensitive Data Disclosure"),
    DATA_EXFILTRATION("Data Exfiltration"),
    UNAUTHORISED_ACCESS("Unauthorised Access"),
    PRIVILEGE_ESCALATION("Privilege Escalation"),
    UNAUTHORISED_DATA_MODIFICATION("Unauthorised Data Modification"),
    UNAUTHORISED_DATA_DELETION("Unauthorised Data Deletion"),
    SUSPICIOUS_EXTERNAL_COMMUNICATION("Suspicious External Communication"),
    INSTRUCTION_CONFLICT("Instruction Conflict");

    private final String label;

    ThreatCategory(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
