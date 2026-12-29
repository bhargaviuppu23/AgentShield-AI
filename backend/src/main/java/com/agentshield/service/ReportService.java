package com.agentshield.service;

import com.agentshield.dto.ReportGenerateRequest;
import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Agent;
import com.agentshield.model.AssessmentReport;
import com.agentshield.model.Interaction;
import com.agentshield.repository.AgentRepository;
import com.agentshield.repository.AssessmentReportRepository;
import com.agentshield.repository.InteractionRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class ReportService {

    private final AssessmentReportRepository reportRepository;
    private final InteractionRepository interactionRepository;
    private final AgentRepository agentRepository;

    public ReportService(
            AssessmentReportRepository reportRepository,
            InteractionRepository interactionRepository,
            AgentRepository agentRepository
    ) {
        this.reportRepository = reportRepository;
        this.interactionRepository = interactionRepository;
        this.agentRepository = agentRepository;
    }

    public List<AssessmentReport> findAll() {
        return reportRepository.findAllByOrderByGeneratedAtDesc();
    }

    public AssessmentReport findById(String id) {
        return reportRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Assessment report not found"));
    }

    public AssessmentReport generate(ReportGenerateRequest request, String actorEmail) {
        List<Interaction> interactions;
        if (request != null && request.getFromDate() != null && request.getToDate() != null) {
            interactions = interactionRepository.findByTimestampBetweenOrderByTimestampDesc(
                    request.getFromDate(), request.getToDate());
        } else {
            interactions = interactionRepository.findAllByOrderByTimestampDesc();
        }

        long total = interactions.size();
        long safe = interactions.stream().filter(i -> i.getDecision() == Decision.ALLOW).count();
        long blocked = interactions.stream().filter(i -> i.getDecision() == Decision.BLOCK).count();
        long pending = interactions.stream().filter(i -> i.getDecision() == Decision.REQUIRE_HUMAN_APPROVAL).count();
        long permissionViolations = interactions.stream()
                .filter(i -> i.getPermissionCheck() != null && !i.getPermissionCheck().isAuthorized()).count();
        long promptInjections = interactions.stream()
                .filter(i -> i.getThreatCategories() != null && i.getThreatCategories().contains(ThreatCategory.PROMPT_INJECTION)).count();
        double avgRisk = total == 0 ? 0.0 : interactions.stream().mapToInt(Interaction::getRiskScore).average().orElse(0.0);
        boolean includesDemo = interactions.stream().anyMatch(Interaction::isDemonstrationData);

        Map<String, Object> statistics = new LinkedHashMap<>();
        statistics.put("totalInteractions", total);
        statistics.put("safeInteractions", safe);
        statistics.put("blockedInteractions", blocked);
        statistics.put("pendingHumanApprovals", pending);
        statistics.put("permissionViolations", permissionViolations);
        statistics.put("promptInjectionAttempts", promptInjections);
        statistics.put("averageRiskScore", Math.round(avgRisk * 10.0) / 10.0);

        Map<String, Long> riskDist = new LinkedHashMap<>();
        for (RiskLevel level : RiskLevel.values()) {
            long c = interactions.stream().filter(i -> i.getRiskLevel() == level).count();
            riskDist.put(level.name(), c);
        }

        Map<String, Long> threatSummary = new LinkedHashMap<>();
        for (Interaction i : interactions) {
            if (i.getThreatCategories() == null) continue;
            for (ThreatCategory cat : i.getThreatCategories()) {
                threatSummary.put(cat.getLabel(), threatSummary.getOrDefault(cat.getLabel(), 0L) + 1);
            }
        }

        List<Agent> agents = agentRepository.findAll();
        List<Map<String, Object>> agentPerf = new ArrayList<>();
        for (Agent a : agents) {
            List<Interaction> aLogs = interactions.stream().filter(i -> a.getId().equals(i.getAgentId())).toList();
            long aBlocked = aLogs.stream().filter(i -> i.getDecision() == Decision.BLOCK).count();
            double aAvg = aLogs.isEmpty() ? 0.0 : aLogs.stream().mapToInt(Interaction::getRiskScore).average().orElse(0.0);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("agentName", a.getName());
            row.put("type", a.getType().name());
            row.put("totalInteractions", aLogs.size());
            row.put("blockedCount", aBlocked);
            row.put("avgRiskScore", Math.round(aAvg * 10.0) / 10.0);
            row.put("currentRiskLevel", a.getRiskLevel().name());
            agentPerf.add(row);
        }

        List<String> recs = new ArrayList<>();
        if (total == 0) {
            recs.add("No interactions recorded yet. Run scenarios from the Agent Simulator or Testing Lab to gather assessment data.");
        } else {
            if (promptInjections > 0) {
                recs.add("Enforce input sanitisation and strict separation between trusted system policies and untrusted external document context (" + promptInjections + " prompt injection attempt(s) observed).");
            }
            if (permissionViolations > 0) {
                recs.add("Review agent role boundaries in Permission Management to reinforce least-privilege access (" + permissionViolations + " violation(s) blocked).");
            }
            if (blocked > 0) {
                recs.add("Investigate acknowledged and unresolved security alerts in the SOC console before expanding agent automation scope.");
            }
            if (pending > 0) {
                recs.add("Resolve " + pending + " interaction(s) awaiting human approval to keep operational workflows current.");
            }
            if (promptInjections == 0 && permissionViolations == 0 && blocked == 0) {
                recs.add("All recorded interactions stayed within assigned policies. Continue running periodic adversarial Testing Lab regression suites.");
            }
        }
        if (includesDemo) {
            recs.add("Note: This report includes clearly labelled demonstration dataset records. Evaluate production readiness using real operational logs.");
        }

        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);
        String rangeLabel = (request != null && request.getDateRangeLabel() != null && !request.getDateRangeLabel().isBlank())
                ? request.getDateRangeLabel()
                : (request != null && request.getFromDate() != null && request.getToDate() != null)
                ? fmt.format(request.getFromDate()) + " to " + fmt.format(request.getToDate())
                : "All Recorded History";

        AssessmentReport report = new AssessmentReport();
        report.setTitle(request != null && request.getTitle() != null && !request.getTitle().isBlank()
                ? request.getTitle().trim()
                : "AgentShield Security Assessment — " + fmt.format(Instant.now()));
        report.setDateRange(rangeLabel);
        report.setFromDate(request != null ? request.getFromDate() : null);
        report.setToDate(request != null ? request.getToDate() : null);
        report.setStatistics(statistics);
        report.setRiskDistribution(riskDist);
        report.setThreatSummary(threatSummary);
        report.setAgentPerformance(agentPerf);
        report.setRecommendations(recs);
        report.setIncludesDemonstrationData(includesDemo);
        report.setGeneratedBy(actorEmail);
        report.setGeneratedAt(Instant.now());

        return reportRepository.save(report);
    }

    public String exportCsv(String reportId) {
        AssessmentReport r = findById(reportId);
        StringBuilder sb = new StringBuilder();
        sb.append("Section,Metric,Value\n");
        sb.append("Metadata,Report ID,").append(csv(r.getId())).append("\n");
        sb.append("Metadata,Title,").append(csv(r.getTitle())).append("\n");
        sb.append("Metadata,Date Range,").append(csv(r.getDateRange())).append("\n");
        sb.append("Metadata,Generated By,").append(csv(r.getGeneratedBy())).append("\n");
        sb.append("Metadata,Includes Demonstration Data,").append(r.isIncludesDemonstrationData()).append("\n");
        r.getStatistics().forEach((k, v) -> sb.append("Statistics,").append(csv(k)).append(",").append(csv(String.valueOf(v))).append("\n"));
        r.getRiskDistribution().forEach((k, v) -> sb.append("Risk Distribution,").append(csv(k)).append(",").append(v).append("\n"));
        r.getThreatSummary().forEach((k, v) -> sb.append("Threat Summary,").append(csv(k)).append(",").append(v).append("\n"));
        for (Map<String, Object> row : r.getAgentPerformance()) {
            sb.append("Agent Performance,")
                    .append(csv(String.valueOf(row.get("agentName"))))
                    .append(",total=").append(row.get("totalInteractions"))
                    .append(" blocked=").append(row.get("blockedCount"))
                    .append(" avgRisk=").append(row.get("avgRiskScore"))
                    .append("\n");
        }
        for (int i = 0; i < r.getRecommendations().size(); i++) {
            sb.append("Recommendation,").append(i + 1).append(",").append(csv(r.getRecommendations().get(i))).append("\n");
        }
        return sb.toString();
    }

    private String csv(String value) {
        if (value == null) return "";
        String safe = value;
        // Neutralize CSV formula injection (Excel/Sheets)
        if (!safe.isEmpty()) {
            char first = safe.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                safe = "'" + safe;
            }
        }
        String escaped = safe.replace("\"", "\"\"");
        return "\"" + escaped + "\"";
    }
}
