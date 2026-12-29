package com.agentshield.model;

import com.agentshield.enums.AgentStatus;
import com.agentshield.enums.AgentType;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

@Document(collection = "agents")
public class Agent {

    @Id
    private String id;

    @Indexed(unique = true)
    private String name;

    private String description;

    private AgentType type;

    private AgentStatus status = AgentStatus.ACTIVE;

    private Set<Permission> permissions = new HashSet<>();

    private RiskLevel riskLevel = RiskLevel.LOW;

    private long totalInteractions;

    private Instant lastActivity;

    private Instant createdAt;

    private Instant updatedAt;

    public Agent() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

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

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }

    public long getTotalInteractions() { return totalInteractions; }
    public void setTotalInteractions(long totalInteractions) { this.totalInteractions = totalInteractions; }

    public Instant getLastActivity() { return lastActivity; }
    public void setLastActivity(Instant lastActivity) { this.lastActivity = lastActivity; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
