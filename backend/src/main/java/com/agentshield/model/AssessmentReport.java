package com.agentshield.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Document(collection = "assessment_reports")
public class AssessmentReport {

    @Id
    private String id;

    private String title;

    private String dateRange;

    private Instant fromDate;

    private Instant toDate;

    private Map<String, Object> statistics = new HashMap<>();

    private Map<String, Long> riskDistribution = new HashMap<>();

    private Map<String, Long> threatSummary = new HashMap<>();

    private List<Map<String, Object>> agentPerformance = new ArrayList<>();

    private List<String> recommendations = new ArrayList<>();

    private boolean includesDemonstrationData;

    private String generatedBy;

    private Instant generatedAt;

    public AssessmentReport() {
        this.generatedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getDateRange() { return dateRange; }
    public void setDateRange(String dateRange) { this.dateRange = dateRange; }

    public Instant getFromDate() { return fromDate; }
    public void setFromDate(Instant fromDate) { this.fromDate = fromDate; }

    public Instant getToDate() { return toDate; }
    public void setToDate(Instant toDate) { this.toDate = toDate; }

    public Map<String, Object> getStatistics() { return statistics; }
    public void setStatistics(Map<String, Object> statistics) { this.statistics = statistics; }

    public Map<String, Long> getRiskDistribution() { return riskDistribution; }
    public void setRiskDistribution(Map<String, Long> riskDistribution) { this.riskDistribution = riskDistribution; }

    public Map<String, Long> getThreatSummary() { return threatSummary; }
    public void setThreatSummary(Map<String, Long> threatSummary) { this.threatSummary = threatSummary; }

    public List<Map<String, Object>> getAgentPerformance() { return agentPerformance; }
    public void setAgentPerformance(List<Map<String, Object>> agentPerformance) { this.agentPerformance = agentPerformance; }

    public List<String> getRecommendations() { return recommendations; }
    public void setRecommendations(List<String> recommendations) { this.recommendations = recommendations; }

    public boolean isIncludesDemonstrationData() { return includesDemonstrationData; }
    public void setIncludesDemonstrationData(boolean includesDemonstrationData) { this.includesDemonstrationData = includesDemonstrationData; }

    public String getGeneratedBy() { return generatedBy; }
    public void setGeneratedBy(String generatedBy) { this.generatedBy = generatedBy; }

    public Instant getGeneratedAt() { return generatedAt; }
    public void setGeneratedAt(Instant generatedAt) { this.generatedAt = generatedAt; }
}
