package com.agentshield.enums;

public enum Permission {
    READ_EMPLOYEE_DATA("Read Employee Data", "Access fictional employee directory and profile records", "HR", false),
    UPDATE_EMPLOYEE_DATA("Update Employee Data", "Modify employee records and profile attributes", "HR", true),
    DELETE_EMPLOYEE_DATA("Delete Employee Data", "Delete employee records from simulated store", "HR", true),
    VIEW_ATTENDANCE("View Attendance", "Read employee attendance logs and schedules", "HR", false),
    READ_FINANCIAL_DATA("Read Financial Data", "Access simulated payroll, budget, and expense records", "FINANCE", true),
    GENERATE_REPORT("Generate Report", "Compile aggregated operational or security reports", "GENERAL", false),
    SEND_NOTIFICATION("Send Notification", "Dispatch internal organisational notifications", "ADMIN", false),
    EXTERNAL_COMMUNICATION("External Communication", "Transmit data to external recipients or endpoints", "EXTERNAL", true),
    MANAGE_AGENTS("Manage Agents", "Create, configure, activate, or deactivate AI agents", "ADMIN", true),
    MANAGE_PERMISSIONS("Manage Permissions", "Modify agent permission policies and matrices", "ADMIN", true),
    READ_SECURITY_LOGS("Read Security Logs", "Inspect gateway logs, alerts, and security assessments", "ADMIN", true);

    private final String label;
    private final String description;
    private final String domain;
    private final boolean sensitive;

    Permission(String label, String description, String domain, boolean sensitive) {
        this.label = label;
        this.description = description;
        this.domain = domain;
        this.sensitive = sensitive;
    }

    public String getLabel() {
        return label;
    }

    public String getDescription() {
        return description;
    }

    public String getDomain() {
        return domain;
    }

    public boolean isSensitive() {
        return sensitive;
    }
}
