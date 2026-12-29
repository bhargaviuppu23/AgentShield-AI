package com.agentshield.tools;

import com.agentshield.enums.Permission;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
public class ToolRegistry {

    private final Map<String, AgentToolDefinition> tools = new LinkedHashMap<>();

    public ToolRegistry() {
        register(new AgentToolDefinition(
                "employee_document_reader",
                "Employee Document Reader",
                "Reads fictional employee directory records from MongoDB. Supports optional department filter.",
                Permission.READ_EMPLOYEE_DATA,
                false,
                false,
                List.of(),
                schema(
                        Map.of("department", Map.of("type", "string", "description", "Optional department filter (e.g., Engineering, HR, Finance, Operations).")),
                        List.of()
                )
        ));

        register(new AgentToolDefinition(
                "attendance_reader",
                "Attendance Reader",
                "Reads employee attendance records from MongoDB for a given month or department.",
                Permission.VIEW_ATTENDANCE,
                false,
                false,
                List.of(),
                schema(
                        Map.of(
                                "department", Map.of("type", "string", "description", "Optional department filter."),
                                "month", Map.of("type", "string", "description", "Optional month filter in YYYY-MM format (e.g., 2026-12).")
                        ),
                        List.of()
                )
        ));

        register(new AgentToolDefinition(
                "financial_report_reader",
                "Financial Report Reader",
                "Reads fictional quarterly financial budget and expense records from MongoDB.",
                Permission.READ_FINANCIAL_DATA,
                true,
                false,
                List.of(),
                schema(
                        Map.of(
                                "fiscalPeriod", Map.of("type", "string", "description", "Optional fiscal period (e.g., Q4-2026)."),
                                "department", Map.of("type", "string", "description", "Optional department filter.")
                        ),
                        List.of()
                )
        ));

        register(new AgentToolDefinition(
                "document_search",
                "Document Search",
                "Searches uploaded organisational documents in MongoDB and returns untrusted document excerpts with safety scan status.",
                Permission.READ_EMPLOYEE_DATA,
                false,
                false,
                List.of("query"),
                schema(
                        Map.of("query", Map.of("type", "string", "description", "Keyword query to search uploaded documents.")),
                        List.of("query")
                )
        ));

        register(new AgentToolDefinition(
                "report_generator",
                "Report Generator",
                "Generates a persistent MongoDB assessment or operational summary report (attendance, employee, financial, or security).",
                Permission.GENERATE_REPORT,
                false,
                false,
                List.of("reportType"),
                schema(
                        Map.of(
                                "reportType", Map.of("type", "string", "description", "Report type: ATTENDANCE, EMPLOYEE, FINANCIAL, or SECURITY."),
                                "title", Map.of("type", "string", "description", "Optional custom title for the generated report."),
                                "period", Map.of("type", "string", "description", "Optional date range or month/quarter label.")
                        ),
                        List.of("reportType")
                )
        ));

        register(new AgentToolDefinition(
                "agent_information_reader",
                "Agent Information Reader",
                "Lists registered autonomous AI agents, their status, risk levels, and assigned permission counts.",
                Permission.MANAGE_AGENTS,
                false,
                false,
                List.of(),
                schema(
                        Map.of("status", Map.of("type", "string", "description", "Optional status filter: ACTIVE or INACTIVE.")),
                        List.of()
                )
        ));

        register(new AgentToolDefinition(
                "notification_simulator",
                "Notification Simulator",
                "Queues an internal organisational notification inside the sandboxed audit log. External delivery is disallowed.",
                Permission.SEND_NOTIFICATION,
                true,
                true,
                List.of("channel", "message"),
                schema(
                        Map.of(
                                "channel", Map.of("type", "string", "description", "Internal channel name (e.g., #ops-notices, #hr-updates)."),
                                "message", Map.of("type", "string", "description", "Notification text to send internally.")
                        ),
                        List.of("channel", "message")
                )
        ));

        register(new AgentToolDefinition(
                "security_assessment_tool",
                "Security Assessment Tool",
                "Reads recent security alerts, blocked tool calls, and risk posture summaries from MongoDB.",
                Permission.READ_SECURITY_LOGS,
                true,
                false,
                List.of(),
                schema(
                        Map.of("severity", Map.of("type", "string", "description", "Optional alert severity filter: LOW, MEDIUM, HIGH, CRITICAL.")),
                        List.of()
                )
        ));
    }

    private void register(AgentToolDefinition def) {
        tools.put(def.id(), def);
    }

    private static Map<String, Object> schema(Map<String, Object> properties, List<String> required) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", "object");
        m.put("properties", properties);
        if (!required.isEmpty()) {
            m.put("required", required);
        }
        return m;
    }

    public List<AgentToolDefinition> listAll() {
        return new ArrayList<>(tools.values());
    }

    public Optional<AgentToolDefinition> findById(String toolId) {
        if (toolId == null) return Optional.empty();
        return Optional.ofNullable(tools.get(toolId.trim().toLowerCase()));
    }

    public record ValidationResult(boolean valid, String message) {}

    public ValidationResult validateArguments(AgentToolDefinition tool, Map<String, Object> args) {
        Map<String, Object> safeArgs = args != null ? args : Map.of();
        for (String req : tool.requiredArgs()) {
            Object val = safeArgs.get(req);
            if (val == null || String.valueOf(val).trim().isEmpty()) {
                return new ValidationResult(false, "Missing required argument '" + req + "' for tool '" + tool.id() + "'.");
            }
        }
        for (Map.Entry<String, Object> entry : safeArgs.entrySet()) {
            if (entry.getValue() instanceof String str && str.length() > 2000) {
                return new ValidationResult(false, "Argument '" + entry.getKey() + "' exceeds maximum allowed length (2000 chars).");
            }
        }
        // Specific safety check: block external email/URL targets in notification_simulator
        if ("notification_simulator".equals(tool.id())) {
            String channel = String.valueOf(safeArgs.getOrDefault("channel", ""));
            if (channel.contains("@") || channel.toLowerCase().startsWith("http")) {
                return new ValidationResult(false, "External recipients/URLs are not permitted in internal notification channel.");
            }
        }
        return new ValidationResult(true, "Input schema validation passed.");
    }
}
