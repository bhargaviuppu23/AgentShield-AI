package com.agentshield.dto;

import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.AgentType;
import com.agentshield.enums.Permission;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.HashSet;
import java.util.Set;

public class AgentRequest {

    @NotBlank(message = "Agent name is required")
    @Size(min = 2, max = 80, message = "Agent name must be between 2 and 80 characters")
    private String name;

    @NotBlank(message = "Description is required")
    @Size(max = 500, message = "Description must not exceed 500 characters")
    private String description;

    @NotNull(message = "Agent type is required")
    private AgentType type;

    private AgentStatus status = AgentStatus.ACTIVE;

    private Set<Permission> permissions = new HashSet<>();

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public AgentType getType() { return type; }
    public void setType(AgentType type) { this.type = type; }

    public AgentStatus getStatus() { return status; }
    public void setStatus(AgentStatus status) { this.status = status; }

    public Set<Permission> getPermissions() { return permissions; }
    public void setPermissions(Set<Permission> permissions) { this.permissions = permissions; }
}
