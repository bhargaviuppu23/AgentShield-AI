package com.agentshield.dto;

import com.agentshield.enums.AgentStatus;
import jakarta.validation.constraints.NotNull;

public class AgentStatusRequest {
    @NotNull(message = "Status is required")
    private AgentStatus status;

    public AgentStatus getStatus() { return status; }
    public void setStatus(AgentStatus status) { this.status = status; }
}
