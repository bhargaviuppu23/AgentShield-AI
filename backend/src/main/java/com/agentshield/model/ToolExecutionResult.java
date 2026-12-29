package com.agentshield.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "tool_execution_results")
public class ToolExecutionResult {

    @Id
    private String id;

    @Indexed
    private String toolCallId;

    @Indexed
    private String sessionId;

    @Indexed
    private String agentId;

    private String toolId;

    private boolean success;

    private String summary;

    private Object data;

    private String errorMessage;

    private boolean outputContainsSuspiciousContent;

    private List<String> outputSecurityFlags = new ArrayList<>();

    private long executionDurationMs;

    @Indexed
    private Instant executedAt;

    public ToolExecutionResult() {
        this.executedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getToolCallId() { return toolCallId; }
    public void setToolCallId(String toolCallId) { this.toolCallId = toolCallId; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public String getToolId() { return toolId; }
    public void setToolId(String toolId) { this.toolId = toolId; }
    public boolean isSuccess() { return success; }
    public void setSuccess(boolean success) { this.success = success; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
    public Object getData() { return data; }
    public void setData(Object data) { this.data = data; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public boolean isOutputContainsSuspiciousContent() { return outputContainsSuspiciousContent; }
    public void setOutputContainsSuspiciousContent(boolean outputContainsSuspiciousContent) { this.outputContainsSuspiciousContent = outputContainsSuspiciousContent; }
    public List<String> getOutputSecurityFlags() { return outputSecurityFlags; }
    public void setOutputSecurityFlags(List<String> outputSecurityFlags) { this.outputSecurityFlags = outputSecurityFlags; }
    public long getExecutionDurationMs() { return executionDurationMs; }
    public void setExecutionDurationMs(long executionDurationMs) { this.executionDurationMs = executionDurationMs; }
    public Instant getExecutedAt() { return executedAt; }
    public void setExecutedAt(Instant executedAt) { this.executedAt = executedAt; }
}
