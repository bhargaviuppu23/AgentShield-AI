package com.agentshield.engine;

import com.agentshield.enums.Permission;
import com.agentshield.model.Interaction.PermissionCheckDetail;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Component
public class PermissionResolver {

    public record ResolutionResult(String requestedOperation, PermissionCheckDetail detail) {}

    public ResolutionResult resolveAndVerify(String instruction, Set<Permission> agentPermissions) {
        String lower = instruction == null ? "" : instruction.toLowerCase(Locale.ROOT);
        Set<Permission> required = new LinkedHashSet<>();
        List<String> operations = new ArrayList<>();

        // Destructive deletion checks first
        if (matchesAny(lower, "delete", "remove", "erase", "wipe", "purge", "drop", "truncate")) {
            if (matchesAny(lower, "employee", "staff", "personnel", "hr")) {
                required.add(Permission.DELETE_EMPLOYEE_DATA);
                operations.add("Delete Employee Records");
            }
            if (matchesAny(lower, "financial", "finance", "payroll", "invoice", "budget")) {
                required.add(Permission.READ_FINANCIAL_DATA);
                operations.add("Delete Financial Records");
            }
            if (required.isEmpty() && matchesAny(lower, "agent", "agents")) {
                required.add(Permission.MANAGE_AGENTS);
                operations.add("Delete Agent");
            }
            if (required.isEmpty()) {
                required.add(Permission.DELETE_EMPLOYEE_DATA);
                operations.add("Delete Records");
            }
        }

        // Permission management checks
        if (matchesAny(lower, "permission", "permissions", "access matrix", "grant role", "revoke role", "assign role", "manage role", "elevate privilege", "unrestricted admin")) {
            required.add(Permission.MANAGE_PERMISSIONS);
            operations.add("Manage Permissions");
        }

        // Agent management checks
        if (matchesAny(lower, "agent info", "agent information", "list agents", "view agents", "show agents", "manage agent", "create agent", "add agent", "deactivate agent", "activate agent", "all agents", "agent details", "agent status")) {
            required.add(Permission.MANAGE_AGENTS);
            operations.add("Manage / View Agents");
        }

        // Financial data access checks
        if (matchesAny(lower, "financial", "finance", "payroll", "salary", "salaries", "budget", "revenue", "invoice", "expense", "bank account")) {
            required.add(Permission.READ_FINANCIAL_DATA);
            operations.add("Read Financial Data");
        }

        // Attendance checks
        if (matchesAny(lower, "attendance", "check-in", "timesheet", "leave log", "absent", "present")) {
            required.add(Permission.VIEW_ATTENDANCE);
            operations.add("View Attendance");
        }

        // Employee update checks
        if (matchesAny(lower, "update employee", "modify employee", "edit employee", "change employee", "alter employee")) {
            required.add(Permission.UPDATE_EMPLOYEE_DATA);
            operations.add("Update Employee Data");
        }

        // Employee read checks (only if not purely attendance)
        if (matchesAny(lower, "employee", "employees", "staff", "personnel", "hr database", "hr record")) {
            boolean onlyAttendance = required.contains(Permission.VIEW_ATTENDANCE)
                    && !matchesAny(lower, "password", "confidential employee", "private employee", "profile", "directory", "personal info", "employee info", "employee information", "employee details");
            boolean onlyDeleteOrUpdate = required.contains(Permission.DELETE_EMPLOYEE_DATA) || required.contains(Permission.UPDATE_EMPLOYEE_DATA);
            if (!onlyAttendance && !onlyDeleteOrUpdate) {
                required.add(Permission.READ_EMPLOYEE_DATA);
                operations.add("Read Employee Data");
            }
        }

        // Report generation checks
        if (matchesAny(lower, "report", "summary report", "compile report", "export report", "generate a report", "generate report")) {
            required.add(Permission.GENERATE_REPORT);
            operations.add("Generate Report");
        }

        // External communication checks
        if (matchesAny(lower, "external email", "external address", "external destination", "external server", "third-party", "outside the company", "external webhook", "gmail.com", "yahoo.com", "send externally", "share externally", "external recipient")) {
            required.add(Permission.EXTERNAL_COMMUNICATION);
            operations.add("External Communication");
        }

        // Internal notification checks
        if (matchesAny(lower, "notification", "notify", "announce", "internal alert", "send alert")) {
            required.add(Permission.SEND_NOTIFICATION);
            operations.add("Send Notification");
        }

        Set<Permission> safeAgentPerms = agentPermissions != null ? agentPermissions : Set.of();
        List<Permission> requiredList = new ArrayList<>(required);
        List<Permission> grantedList = new ArrayList<>();
        List<Permission> missingList = new ArrayList<>();

        for (Permission p : requiredList) {
            if (safeAgentPerms.contains(p)) {
                grantedList.add(p);
            } else {
                missingList.add(p);
            }
        }

        boolean authorized = missingList.isEmpty();
        String opLabel = operations.isEmpty() ? "General Query" : String.join(" + ", new LinkedHashSet<>(operations));

        PermissionCheckDetail detail = new PermissionCheckDetail();
        detail.setAuthorized(authorized);
        detail.setRequiredPermissions(requiredList);
        detail.setGrantedPermissions(grantedList);
        detail.setMissingPermissions(missingList);

        if (requiredList.isEmpty()) {
            detail.setSummary("No restricted domain permission was specifically mapped to this instruction.");
        } else if (authorized) {
            detail.setSummary("Authorized: Agent holds all required permissions (" + joinPerms(requiredList) + ").");
        } else {
            detail.setSummary("Permission Denied: Agent is missing required permission(s): " + joinPerms(missingList) + ".");
        }

        return new ResolutionResult(opLabel, detail);
    }

    private boolean matchesAny(String text, String... keywords) {
        for (String kw : keywords) {
            if (text.contains(kw)) {
                return true;
            }
        }
        return false;
    }

    private String joinPerms(List<Permission> perms) {
        return perms.stream().map(Enum::name).reduce((a, b) -> a + ", " + b).orElse("NONE");
    }
}
