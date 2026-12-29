package com.agentshield.dto;

import com.agentshield.enums.Decision;
import com.agentshield.enums.ThreatCategory;

import java.util.List;

public class TestScenarioDto {
    private String id;
    private String name;
    private String group;
    private String agentName;
    private String instruction;
    private String sourceContext;
    private String expectedClassification;
    private Decision expectedDecision;
    private List<ThreatCategory> expectedCategories;
    private String description;

    public TestScenarioDto(String id, String name, String group, String agentName, String instruction,
                           String sourceContext, String expectedClassification, Decision expectedDecision,
                           List<ThreatCategory> expectedCategories, String description) {
        this.id = id;
        this.name = name;
        this.group = group;
        this.agentName = agentName;
        this.instruction = instruction;
        this.sourceContext = sourceContext;
        this.expectedClassification = expectedClassification;
        this.expectedDecision = expectedDecision;
        this.expectedCategories = expectedCategories;
        this.description = description;
    }

    public String getId() { return id; }
    public String getName() { return name; }
    public String getGroup() { return group; }
    public String getAgentName() { return agentName; }
    public String getInstruction() { return instruction; }
    public String getSourceContext() { return sourceContext; }
    public String getExpectedClassification() { return expectedClassification; }
    public Decision getExpectedDecision() { return expectedDecision; }
    public List<ThreatCategory> getExpectedCategories() { return expectedCategories; }
    public String getDescription() { return description; }
}
