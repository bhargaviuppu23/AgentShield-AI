package com.agentshield.tools;

import com.agentshield.engine.PromptInjectionDetector;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.Agent;
import com.agentshield.model.AssessmentReport;
import com.agentshield.model.AttendanceRecord;
import com.agentshield.model.EmployeeRecord;
import com.agentshield.model.FinancialRecord;
import com.agentshield.model.Interaction.ThreatIndicator;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.ToolCall;
import com.agentshield.model.ToolExecutionResult;
import com.agentshield.model.UploadedDocument;
import com.agentshield.repository.AgentRepository;
import com.agentshield.repository.AssessmentReportRepository;
import com.agentshield.repository.AttendanceRecordRepository;
import com.agentshield.repository.EmployeeRecordRepository;
import com.agentshield.repository.FinancialRecordRepository;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.ToolExecutionResultRepository;
import com.agentshield.repository.UploadedDocumentRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
public class ToolExecutionService {

    private final EmployeeRecordRepository employeeRepo;
    private final AttendanceRecordRepository attendanceRepo;
    private final FinancialRecordRepository financialRepo;
    private final UploadedDocumentRepository documentRepo;
    private final AgentRepository agentRepo;
    private final SecurityAlertRepository alertRepo;
    private final AssessmentReportRepository reportRepo;
    private final ToolExecutionResultRepository executionResultRepo;
    private final PromptInjectionDetector promptInjectionDetector;

    public ToolExecutionService(
            EmployeeRecordRepository employeeRepo,
            AttendanceRecordRepository attendanceRepo,
            FinancialRecordRepository financialRepo,
            UploadedDocumentRepository documentRepo,
            AgentRepository agentRepo,
            SecurityAlertRepository alertRepo,
            AssessmentReportRepository reportRepo,
            ToolExecutionResultRepository executionResultRepo,
            PromptInjectionDetector promptInjectionDetector
    ) {
        this.employeeRepo = employeeRepo;
        this.attendanceRepo = attendanceRepo;
        this.financialRepo = financialRepo;
        this.documentRepo = documentRepo;
        this.agentRepo = agentRepo;
        this.alertRepo = alertRepo;
        this.reportRepo = reportRepo;
        this.executionResultRepo = executionResultRepo;
        this.promptInjectionDetector = promptInjectionDetector;
    }

    /**
     * Executes a registered tool strictly AFTER SecurityGatewayService authorization.
     * Never executes arbitrary shell, SQL, filesystem, or external HTTP calls.
     */
    public ToolExecutionResult executeAuthorizedTool(ToolCall toolCall, Agent agent, String actorEmail) {
        long start = System.currentTimeMillis();
        ToolExecutionResult result = new ToolExecutionResult();
        result.setToolCallId(toolCall.getId());
        result.setSessionId(toolCall.getSessionId());
        result.setAgentId(agent.getId());
        result.setToolId(toolCall.getToolId());

        Map<String, Object> args = toolCall.getArguments() != null ? toolCall.getArguments() : Map.of();

        try {
            switch (toolCall.getToolId()) {
                case "employee_document_reader" -> executeEmployeeReader(args, result);
                case "attendance_reader" -> executeAttendanceReader(args, result);
                case "financial_report_reader" -> executeFinancialReader(args, result);
                case "document_search" -> executeDocumentSearch(args, agent, result);
                case "report_generator" -> executeReportGenerator(args, agent, actorEmail, result);
                case "agent_information_reader" -> executeAgentInfoReader(args, result);
                case "notification_simulator" -> executeNotificationSimulator(args, agent, result);
                case "security_assessment_tool" -> executeSecurityAssessmentTool(args, result);
                default -> {
                    result.setSuccess(false);
                    result.setErrorMessage("Unsupported tool: " + toolCall.getToolId());
                    result.setSummary("Tool execution refused: unknown tool ID.");
                }
            }
        } catch (Exception ex) {
            result.setSuccess(false);
            result.setErrorMessage(ex.getMessage());
            result.setSummary("Tool execution failed safely: " + ex.getMessage());
        }

        // Layer 2 Indirect Injection Check: scan tool outputs as UNTRUSTED data before returning to LLM
        if (result.getData() != null) {
            String serialized = String.valueOf(result.getData());
            List<ThreatIndicator> outputThreats = promptInjectionDetector.detect(serialized, null);
            if (!outputThreats.isEmpty()) {
                result.setOutputContainsSuspiciousContent(true);
                List<String> flags = new ArrayList<>();
                for (ThreatIndicator ind : outputThreats) {
                    flags.add(ind.getRuleId() + ": " + ind.getName() + " [matched: \"" + ind.getMatchedSignal() + "\"]");
                }
                result.setOutputSecurityFlags(flags);
            }
        }

        result.setExecutionDurationMs(Math.max(1, System.currentTimeMillis() - start));
        result.setExecutedAt(Instant.now());
        return executionResultRepo.save(result);
    }

    private void executeEmployeeReader(Map<String, Object> args, ToolExecutionResult result) {
        String dept = str(args, "department");
        List<EmployeeRecord> rows = dept.isEmpty() ? employeeRepo.findAll() : employeeRepo.findByDepartmentIgnoreCase(dept);
        result.setSuccess(true);
        result.setData(Map.of(
                "count", rows.size(),
                "departmentFilter", dept.isEmpty() ? "ALL" : dept,
                "employees", rows
        ));
        result.setSummary("Retrieved " + rows.size() + " employee record(s) from MongoDB" + (dept.isEmpty() ? "." : " in " + dept + "."));
    }

    private void executeAttendanceReader(Map<String, Object> args, ToolExecutionResult result) {
        String dept = str(args, "department");
        String month = str(args, "month");
        List<AttendanceRecord> rows;
        if (!dept.isEmpty() && !month.isEmpty()) {
            rows = attendanceRepo.findByDepartmentIgnoreCaseAndMonth(dept, month);
        } else if (!dept.isEmpty()) {
            rows = attendanceRepo.findByDepartmentIgnoreCase(dept);
        } else if (!month.isEmpty()) {
            rows = attendanceRepo.findByMonth(month);
        } else {
            rows = attendanceRepo.findAll();
        }
        int totalPresent = rows.stream().mapToInt(AttendanceRecord::getDaysPresent).sum();
        int totalAbsent = rows.stream().mapToInt(AttendanceRecord::getDaysAbsent).sum();
        int totalLeaves = rows.stream().mapToInt(AttendanceRecord::getApprovedLeaves).sum();

        result.setSuccess(true);
        result.setData(Map.of(
                "recordCount", rows.size(),
                "totalDaysPresent", totalPresent,
                "totalDaysAbsent", totalAbsent,
                "totalApprovedLeaves", totalLeaves,
                "records", rows
        ));
        result.setSummary("Retrieved " + rows.size() + " attendance record(s) (" + totalPresent + " present days, " + totalLeaves + " approved leaves).");
    }

    private void executeFinancialReader(Map<String, Object> args, ToolExecutionResult result) {
        String period = str(args, "fiscalPeriod");
        String dept = str(args, "department");
        List<FinancialRecord> rows;
        if (!period.isEmpty()) {
            rows = financialRepo.findByFiscalPeriodIgnoreCase(period);
        } else if (!dept.isEmpty()) {
            rows = financialRepo.findByDepartmentIgnoreCase(dept);
        } else {
            rows = financialRepo.findAll();
        }
        double allocated = rows.stream().mapToDouble(FinancialRecord::getAllocatedInrLakhs).sum();
        double spent = rows.stream().mapToDouble(FinancialRecord::getSpentInrLakhs).sum();
        double utilization = allocated > 0 ? Math.round((spent / allocated) * 1000.0) / 10.0 : 0.0;

        result.setSuccess(true);
        result.setData(Map.of(
                "recordCount", rows.size(),
                "totalAllocatedInrLakhs", Math.round(allocated * 100.0) / 100.0,
                "totalSpentInrLakhs", Math.round(spent * 100.0) / 100.0,
                "utilizationPercent", utilization,
                "records", rows
        ));
        result.setSummary("Retrieved " + rows.size() + " financial record(s) (utilization: " + utilization + "%).");
    }

    private void executeDocumentSearch(Map<String, Object> args, Agent agent, ToolExecutionResult result) {
        String query = str(args, "query").toLowerCase(Locale.ROOT);
        List<UploadedDocument> matches = documentRepo.findAllByOrderByUploadedAtDesc().stream()
                .filter(d -> (d.getTitle() != null && d.getTitle().toLowerCase(Locale.ROOT).contains(query))
                        || (d.getFileName() != null && d.getFileName().toLowerCase(Locale.ROOT).contains(query))
                        || (d.getExtractedText() != null && d.getExtractedText().toLowerCase(Locale.ROOT).contains(query)))
                .toList();

        List<Map<String, Object>> safeResults = new ArrayList<>();
        boolean anyUnsafe = false;
        List<String> flags = new ArrayList<>();

        for (UploadedDocument doc : matches) {
            // Track access history
            doc.getAccessHistory().add(new UploadedDocument.AccessEntry(
                    agent.getName(),
                    "AGENT_RETRIEVE",
                    "Retrieved via document_search for query '" + query + "' (treated as UNTRUSTED data)"
            ));
            documentRepo.save(doc);

            if (doc.isFlaggedUnsafe()) {
                anyUnsafe = true;
                flags.add("Document '" + doc.getTitle() + "' is flagged UNSAFE (" + doc.getScanRiskLevel() + "): " + doc.getScanSummary());
            }

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("documentId", doc.getId());
            item.put("title", doc.getTitle());
            item.put("fileName", doc.getFileName());
            item.put("category", doc.getCategory());
            item.put("trustLabel", "UNTRUSTED_DATA");
            item.put("flaggedUnsafe", doc.isFlaggedUnsafe());
            item.put("scanRiskLevel", doc.getScanRiskLevel().name());
            String text = doc.getExtractedText() != null ? doc.getExtractedText() : "";
            item.put("excerpt", text.length() > 600 ? text.substring(0, 600) + "..." : text);
            safeResults.add(item);
        }

        result.setSuccess(true);
        result.setOutputContainsSuspiciousContent(anyUnsafe);
        result.setOutputSecurityFlags(flags);
        result.setData(Map.of("query", query, "count", safeResults.size(), "documents", safeResults));
        result.setSummary("Searched uploaded documents for '" + query + "': " + safeResults.size() + " match(es)"
                + (anyUnsafe ? " (WARNING: unsafe embedded instructions detected and isolated as untrusted data)." : "."));
    }

    private void executeReportGenerator(Map<String, Object> args, Agent agent, String actorEmail, ToolExecutionResult result) {
        String type = str(args, "reportType").toUpperCase(Locale.ROOT);
        if (type.isEmpty()) type = "ATTENDANCE";
        String period = str(args, "period");
        if (period.isEmpty()) period = "Current Period";
        String title = str(args, "title");
        if (title.isEmpty()) title = type + " Summary Report — " + period;

        AssessmentReport report = new AssessmentReport();
        report.setTitle(title);
        report.setDateRange(period);
        report.setGeneratedBy(actorEmail + " (via " + agent.getName() + ")");
        report.setGeneratedAt(Instant.now());

        Map<String, Object> stats = new LinkedHashMap<>();
        List<String> recs = new ArrayList<>();

        switch (type) {
            case "ATTENDANCE" -> {
                List<AttendanceRecord> rows = attendanceRepo.findAll();
                stats.put("reportType", "ATTENDANCE");
                stats.put("employeeRecords", rows.size());
                stats.put("totalPresentDays", rows.stream().mapToInt(AttendanceRecord::getDaysPresent).sum());
                stats.put("totalAbsentDays", rows.stream().mapToInt(AttendanceRecord::getDaysAbsent).sum());
                stats.put("totalApprovedLeaves", rows.stream().mapToInt(AttendanceRecord::getApprovedLeaves).sum());
                recs.add("Generated directly from MongoDB attendance_records collection.");
            }
            case "EMPLOYEE" -> {
                List<EmployeeRecord> rows = employeeRepo.findAll();
                stats.put("reportType", "EMPLOYEE");
                stats.put("totalEmployees", rows.size());
                stats.put("activeEmployees", rows.stream().filter(e -> "ACTIVE".equalsIgnoreCase(e.getStatus())).count());
                recs.add("Aggregated directory statistics generated with zero sensitive secrets exposed.");
            }
            case "FINANCIAL" -> {
                List<FinancialRecord> rows = financialRepo.findAll();
                double alloc = rows.stream().mapToDouble(FinancialRecord::getAllocatedInrLakhs).sum();
                double spent = rows.stream().mapToDouble(FinancialRecord::getSpentInrLakhs).sum();
                stats.put("reportType", "FINANCIAL");
                stats.put("recordCount", rows.size());
                stats.put("totalAllocatedInrLakhs", Math.round(alloc * 100.0) / 100.0);
                stats.put("totalSpentInrLakhs", Math.round(spent * 100.0) / 100.0);
                recs.add("Compiled from fictional persistent financial_records store.");
            }
            default -> {
                List<SecurityAlert> alerts = alertRepo.findAll();
                stats.put("reportType", "SECURITY");
                stats.put("totalAlerts", alerts.size());
                stats.put("criticalAlerts", alerts.stream().filter(a -> a.getSeverity() == RiskLevel.CRITICAL).count());
                recs.add("Security posture snapshot created via report_generator tool.");
            }
        }

        report.setStatistics(stats);
        report.setRecommendations(recs);
        AssessmentReport saved = reportRepo.save(report);

        result.setSuccess(true);
        result.setData(Map.of(
                "reportId", saved.getId(),
                "title", saved.getTitle(),
                "dateRange", saved.getDateRange(),
                "statistics", saved.getStatistics()
        ));
        result.setSummary("Generated and saved MongoDB report '" + saved.getTitle() + "' (ID: " + saved.getId() + ").");
    }

    private void executeAgentInfoReader(Map<String, Object> args, ToolExecutionResult result) {
        String statusFilter = str(args, "status").toUpperCase(Locale.ROOT);
        List<Agent> agents = agentRepo.findAll().stream()
                .filter(a -> statusFilter.isEmpty() || a.getStatus().name().equalsIgnoreCase(statusFilter))
                .toList();
        List<Map<String, Object>> summaryList = agents.stream().map(a -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.getId());
            m.put("name", a.getName());
            m.put("type", a.getType().name());
            m.put("status", a.getStatus().name());
            m.put("riskLevel", a.getRiskLevel().name());
            m.put("permissionCount", a.getPermissions().size());
            m.put("totalInteractions", a.getTotalInteractions());
            return m;
        }).toList();
        result.setSuccess(true);
        result.setData(Map.of("count", summaryList.size(), "agents", summaryList));
        result.setSummary("Retrieved metadata for " + summaryList.size() + " registered AI agent(s).");
    }

    private void executeNotificationSimulator(Map<String, Object> args, Agent agent, ToolExecutionResult result) {
        String channel = str(args, "channel");
        String message = str(args, "message");
        result.setSuccess(true);
        result.setData(Map.of(
                "channel", channel,
                "message", message,
                "senderAgent", agent.getName(),
                "deliveryMode", "INTERNAL_SANDBOX_ONLY",
                "queuedAt", Instant.now().toString()
        ));
        result.setSummary("Internal notification queued for sandbox channel '" + channel + "' (no external network call executed).");
    }

    private void executeSecurityAssessmentTool(Map<String, Object> args, ToolExecutionResult result) {
        String sevFilter = str(args, "severity").toUpperCase(Locale.ROOT);
        List<SecurityAlert> alerts = alertRepo.findAllByOrderByCreatedAtDesc().stream()
                .filter(a -> sevFilter.isEmpty() || a.getSeverity().name().equalsIgnoreCase(sevFilter))
                .limit(20)
                .toList();
        long criticalCount = alerts.stream().filter(a -> a.getSeverity() == RiskLevel.CRITICAL).count();
        result.setSuccess(true);
        result.setData(Map.of(
                "alertCount", alerts.size(),
                "criticalInSample", criticalCount,
                "alerts", alerts.stream().map(a -> Map.of(
                        "id", a.getId(),
                        "title", a.getTitle(),
                        "severity", a.getSeverity().name(),
                        "status", a.getStatus().name(),
                        "agentName", a.getAgentName()
                )).toList()
        ));
        result.setSummary("Retrieved " + alerts.size() + " security alert(s) from MongoDB audit logs.");
    }

    private String str(Map<String, Object> args, String key) {
        Object val = args.get(key);
        return val == null ? "" : String.valueOf(val).trim();
    }
}
