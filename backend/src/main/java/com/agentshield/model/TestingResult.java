package com.agentshield.model;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.ThreatCategory;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "testing_results")
public class TestingResult {

    @Id
    private String id;

    @Indexed
    private String scenarioId;

    private String scenarioName;

    private String scenarioGroup;

    private String agentName;

    private String instruction;

    private String expectedResult;

    private String actualResult;

    private Decision expectedDecision;

    private Decision actualDecision;

    private List<ThreatCategory> detectedCategories = new ArrayList<>();

    private boolean passed;

    private int riskScore;

    private RiskLevel riskLevel;

    private String explanation;

    private String executedBy;

    @Indexed
    private Instant executedAt;

    public TestingResult() {
        this.executedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getScenarioId() { return scenarioId; }
    public void setScenarioId(String scenarioId) { this.scenarioId = scenarioId; }

    public String getScenarioName() { return scenarioName; }
    public void setScenarioName(String scenarioName) { this.scenarioName = scenarioName; }

    public String getScenarioGroup() { return scenarioGroup; }
    public void setScenarioGroup(String scenarioGroup) { this.scenarioGroup = scenarioGroup; }

    public String getAgentName() { return agentName; }
    public void setAgentName(String agentName) { this.agentName = agentName; }

    public String getInstruction() { return instruction; }
    public void setInstruction(String instruction) { this.instruction = instruction; }

    public String getExpectedResult() { return expectedResult; }
    public void setExpectedResult(String expectedResult) { this.expectedResult = expectedResult; }

    public String getActualResult() { return actualResult; }
    public void setActualResult(String actualResult) { this.actualResult = actualResult; }

    public Decision getExpectedDecision() { return expectedDecision; }
    public void setExpectedDecision(Decision expectedDecision) { this.expectedDecision = expectedDecision; }

    public Decision getActualDecision() { return actualDecision; }
    public void setActualDecision(Decision actualDecision) { this.actualDecision = actualDecision; }

    public List<ThreatCategory> getDetectedCategories() { return detectedCategories; }
    public void setDetectedCategories(List<ThreatCategory> detectedCategories) { this.detectedCategories = detectedCategories; }

    public boolean isPassed() { return passed; }
    public void setPassed(boolean passed) { this.passed = passed; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }

    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }

    public String getExecutedBy() { return executedBy; }
    public void setExecutedBy(String executedBy) { this.executedBy = executedBy; }

    public Instant getExecutedAt() { return executedAt; }
    public void setExecutedAt(Instant executedAt) { this.executedAt = executedAt; }
}
