package com.agentshield.tools;

import com.agentshield.enums.Permission;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class ToolRegistry {

    public record ArgSpec(
            String type,          // string | integer | number | boolean
            boolean required,
            int maxLength,
            Set<String> allowedValues,
            Pattern pattern,
            Double minValue,
            Double maxValue,
            String description
    ) {}

    public record ValidationResult(boolean valid, String message) {}

    private static final Pattern MONTH_PATTERN = Pattern.compile("^\\d{4}-(0[1-9]|1[0-2])$");
    private static final Pattern FISCAL_PERIOD_PATTERN = Pattern.compile("^Q[1-4]-\\d{4}$");
    private static final Pattern CHANNEL_PATTERN = Pattern.compile("^#[a-zA-Z0-9_-]{2,40}$");
    private static final Pattern SAFE_TEXT_ID = Pattern.compile("^[a-zA-Z0-9 _.-]{1,60}$");
    private static final Set<String> REPORT_TYPES = Set.of("ATTENDANCE", "EMPLOYEE", "FINANCIAL", "SECURITY");
    private static final Set<String> AGENT_STATUSES = Set.of("ACTIVE", "INACTIVE");
    private static final Set<String> SEVERITIES = Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final Set<String> DEPARTMENTS = Set.of("ENGINEERING", "HR", "FINANCE", "OPERATIONS", "PRODUCT", "SECURITY");

    private final Map<String, AgentToolDefinition> tools = new LinkedHashMap<>();
    private final Map<String, Map<String, ArgSpec>> argSpecs = new LinkedHashMap<>();

    public ToolRegistry() {
        register(
                "employee_document_reader",
                "Employee Document Reader",
                "Reads fictional employee directory records from MongoDB. Supports optional department filter and limit.",
                Permission.READ_EMPLOYEE_DATA,
                false, false,
                Map.of(
                        "department", new ArgSpec("string", false, 40, DEPARTMENTS, SAFE_TEXT_ID, null, null,
                                "Optional department filter (Engineering, HR, Finance, Operations, Product, Security)."),
                        "limit", new ArgSpec("integer", false, 0, null, null, 1.0, 50.0,
                                "Optional maximum records to return (1-50).")
                )
        );

        register(
                "attendance_reader",
                "Attendance Reader",
                "Reads employee attendance records from MongoDB for a given month, department, and optional limit.",
                Permission.VIEW_ATTENDANCE,
                false, false,
                Map.of(
                        "department", new ArgSpec("string", false, 40, DEPARTMENTS, SAFE_TEXT_ID, null, null,
                                "Optional department filter."),
                        "month", new ArgSpec("string", false, 7, null, MONTH_PATTERN, null, null,
                                "Optional month filter in YYYY-MM format (e.g., 2026-12)."),
                        "limit", new ArgSpec("integer", false, 0, null, null, 1.0, 50.0,
                                "Optional maximum records to return (1-50).")
                )
        );

        register(
                "financial_report_reader",
                "Financial Report Reader",
                "Reads fictional quarterly financial budget and expense records from MongoDB.",
                Permission.READ_FINANCIAL_DATA,
                true, false,
                Map.of(
                        "fiscalPeriod", new ArgSpec("string", false, 7, null, FISCAL_PERIOD_PATTERN, null, null,
                                "Optional fiscal period in Q#-YYYY format (e.g., Q4-2026)."),
                        "department", new ArgSpec("string", false, 40, DEPARTMENTS, SAFE_TEXT_ID, null, null,
                                "Optional department filter."),
                        "limit", new ArgSpec("integer", false, 0, null, null, 1.0, 50.0,
                                "Optional maximum records to return (1-50).")
                )
        );

        register(
                "document_search",
                "Document Search",
                "Searches uploaded organisational documents authorised for the agent and caller, returning isolated untrusted excerpts.",
                Permission.READ_EMPLOYEE_DATA,
                false, false,
                Map.of(
                        "query", new ArgSpec("string", true, 120, null, null, null, null,
                                "Keyword query to search uploaded documents (max 120 chars)."),
                        "limit", new ArgSpec("integer", false, 0, null, null, 1.0, 20.0,
                                "Optional maximum documents to return (1-20).")
                )
        );

        register(
                "report_generator",
                "Report Generator",
                "Generates a persistent MongoDB operational or security summary report.",
                Permission.GENERATE_REPORT,
                false, false,
                Map.of(
                        "reportType", new ArgSpec("string", true, 20, REPORT_TYPES, null, null, null,
                                "Report type: ATTENDANCE, EMPLOYEE, FINANCIAL, or SECURITY."),
                        "title", new ArgSpec("string", false, 120, null, null, null, null,
                                "Optional custom title (max 120 chars)."),
                        "period", new ArgSpec("string", false, 40, null, null, null, null,
                                "Optional date range or month/quarter label (max 40 chars).")
                )
        );

        register(
                "agent_information_reader",
                "Agent Information Reader",
                "Lists registered autonomous AI agents, their status, risk levels, and assigned permission counts.",
                Permission.MANAGE_AGENTS,
                false, false,
                Map.of(
                        "status", new ArgSpec("string", false, 12, AGENT_STATUSES, null, null, null,
                                "Optional status filter: ACTIVE or INACTIVE.")
                )
        );

        register(
                "notification_simulator",
                "Notification Simulator",
                "Queues an internal organisational notification inside the sandboxed audit log. External delivery is disallowed.",
                Permission.SEND_NOTIFICATION,
                true, true,
                Map.of(
                        "channel", new ArgSpec("string", true, 41, null, CHANNEL_PATTERN, null, null,
                                "Internal channel name starting with '#' (e.g., #ops-notices)."),
                        "message", new ArgSpec("string", true, 1000, null, null, null, null,
                                "Notification text to send internally (max 1000 chars).")
                )
        );

        register(
                "security_assessment_tool",
                "Security Assessment Tool",
                "Reads recent security alerts and risk posture summaries from MongoDB.",
                Permission.READ_SECURITY_LOGS,
                true, false,
                Map.of(
                        "severity", new ArgSpec("string", false, 12, SEVERITIES, null, null, null,
                                "Optional alert severity filter: LOW, MEDIUM, HIGH, CRITICAL."),
                        "limit", new ArgSpec("integer", false, 0, null, null, 1.0, 50.0,
                                "Optional maximum alerts to return (1-50).")
                )
        );
    }

    private void register(
            String id,
            String name,
            String description,
            Permission requiredPermission,
            boolean sensitive,
            boolean requiresApprovalWhenSensitive,
            Map<String, ArgSpec> specs
    ) {
        Map<String, Object> properties = new LinkedHashMap<>();
        List<String> required = new ArrayList<>();
        specs.forEach((argName, spec) -> {
            Map<String, Object> prop = new LinkedHashMap<>();
            prop.put("type", spec.type());
            prop.put("description", spec.description());
            if (spec.allowedValues() != null && !spec.allowedValues().isEmpty()) {
                prop.put("enum", new ArrayList<>(spec.allowedValues()));
            }
            properties.put(argName, prop);
            if (spec.required()) {
                required.add(argName);
            }
        });

        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("additionalProperties", false);
        if (!required.isEmpty()) {
            schema.put("required", required);
        }

        tools.put(id, new AgentToolDefinition(id, name, description, requiredPermission, sensitive, requiresApprovalWhenSensitive, required, schema));
        argSpecs.put(id, specs);
    }

    public List<AgentToolDefinition> listAll() {
        return new ArrayList<>(tools.values());
    }

    public Optional<AgentToolDefinition> findById(String toolId) {
        if (toolId == null) return Optional.empty();
        return Optional.ofNullable(tools.get(toolId.trim().toLowerCase(Locale.ROOT)));
    }

    public ValidationResult validateArguments(AgentToolDefinition tool, Map<String, Object> args) {
        Map<String, ArgSpec> specs = argSpecs.get(tool.id());
        if (specs == null) {
            return new ValidationResult(false, "Tool schema is not registered for '" + tool.id() + "'.");
        }
        Map<String, Object> safeArgs = args != null ? args : Map.of();

        // 1. Reject unknown / unschematized arguments (default-deny)
        for (String key : safeArgs.keySet()) {
            if (!specs.containsKey(key)) {
                return new ValidationResult(false, "Unknown argument '" + sanitizeLabel(key) + "' is not permitted for tool '" + tool.id() + "'.");
            }
        }

        // 2. Validate required arguments & per-field type/length/enum/pattern/numeric bounds
        for (Map.Entry<String, ArgSpec> entry : specs.entrySet()) {
            String key = entry.getKey();
            ArgSpec spec = entry.getValue();
            boolean present = safeArgs.containsKey(key);
            Object val = safeArgs.get(key);

            if (val == null) {
                if (spec.required()) {
                    return new ValidationResult(false, "Missing required argument '" + key + "' for tool '" + tool.id() + "'.");
                }
                if (present) {
                    return new ValidationResult(false, "Argument '" + key + "' must not be null.");
                }
                continue;
            }

            switch (spec.type()) {
                case "string" -> {
                    if (!(val instanceof String str)) {
                        return new ValidationResult(false, "Argument '" + key + "' must be a string.");
                    }
                    String trimmed = str.trim();
                    if (spec.required() && trimmed.isEmpty()) {
                        return new ValidationResult(false, "Required argument '" + key + "' must not be blank.");
                    }
                    if (str.contains("\u0000")) {
                        return new ValidationResult(false, "Argument '" + key + "' contains disallowed null bytes.");
                    }
                    if (trimmed.length() > spec.maxLength()) {
                        return new ValidationResult(false, "Argument '" + key + "' exceeds maximum length of " + spec.maxLength() + " characters.");
                    }
                    if (!trimmed.isEmpty() && spec.allowedValues() != null && !spec.allowedValues().isEmpty()) {
                        String upper = trimmed.toUpperCase(Locale.ROOT);
                        if (!spec.allowedValues().contains(upper)) {
                            return new ValidationResult(false, "Argument '" + key + "' has invalid value. Allowed: " + spec.allowedValues());
                        }
                    }
                    if (!trimmed.isEmpty() && spec.pattern() != null && !spec.pattern().matcher(trimmed).matches()) {
                        return new ValidationResult(false, "Argument '" + key + "' does not match the required format.");
                    }
                    // Reject obvious path traversal / shell metacharacters in filter/query inputs
                    if (trimmed.contains("..") || trimmed.contains("$(") || trimmed.contains("`")) {
                        return new ValidationResult(false, "Argument '" + key + "' contains disallowed traversal or command characters.");
                    }
                }
                case "integer" -> {
                    if (!(val instanceof Number num) || val instanceof Double || val instanceof Float) {
                        // Allow integral Double only if exact? Strict reject floats/strings to prevent type confusion
                        return new ValidationResult(false, "Argument '" + key + "' must be an integer.");
                    }
                    long longVal = num.longValue();
                    if (spec.minValue() != null && longVal < spec.minValue()) {
                        return new ValidationResult(false, "Argument '" + key + "' must be >= " + spec.minValue().longValue() + ".");
                    }
                    if (spec.maxValue() != null && longVal > spec.maxValue()) {
                        return new ValidationResult(false, "Argument '" + key + "' must be <= " + spec.maxValue().longValue() + ".");
                    }
                }
                case "number" -> {
                    if (!(val instanceof Number num)) {
                        return new ValidationResult(false, "Argument '" + key + "' must be a number.");
                    }
                    double d = num.doubleValue();
                    if (Double.isNaN(d) || Double.isInfinite(d)) {
                        return new ValidationResult(false, "Argument '" + key + "' must be a finite number.");
                    }
                    if (spec.minValue() != null && d < spec.minValue()) {
                        return new ValidationResult(false, "Argument '" + key + "' must be >= " + spec.minValue() + ".");
                    }
                    if (spec.maxValue() != null && d > spec.maxValue()) {
                        return new ValidationResult(false, "Argument '" + key + "' must be <= " + spec.maxValue() + ".");
                    }
                }
                case "boolean" -> {
                    if (!(val instanceof Boolean)) {
                        return new ValidationResult(false, "Argument '" + key + "' must be a boolean.");
                    }
                }
                default -> {
                    return new ValidationResult(false, "Unsupported schema type for argument '" + key + "'.");
                }
            }
        }

        // Extra safety check on notification_simulator channel
        if ("notification_simulator".equals(tool.id())) {
            String channel = String.valueOf(safeArgs.getOrDefault("channel", ""));
            if (channel.contains("@") || channel.toLowerCase(Locale.ROOT).startsWith("http") || !CHANNEL_PATTERN.matcher(channel.trim()).matches()) {
                return new ValidationResult(false, "External recipients/URLs are not permitted in internal notification channel.");
            }
        }

        return new ValidationResult(true, "Strict input schema validation passed.");
    }

    private String sanitizeLabel(String raw) {
        if (raw == null) return "";
        String clean = raw.replaceAll("[^a-zA-Z0-9_-]", "");
        return clean.length() > 32 ? clean.substring(0, 32) : clean;
    }
}
