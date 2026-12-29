package com.agentshield.model;

import com.agentshield.enums.Permission;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

@Document(collection = "agent_permissions")
public class AgentPermissionRecord {

    @Id
    private String id;

    @Indexed(unique = true)
    private String agentId;

    private Set<Permission> permissions = new HashSet<>();

    private String updatedBy;

    private Instant updatedAt;

    public AgentPermissionRecord() {
        this.updatedAt = Instant.now();
    }

    public AgentPermissionRecord(String agentId, Set<Permission> permissions, String updatedBy) {
        this.agentId = agentId;
        this.permissions = permissions != null ? new HashSet<>(permissions) : new HashSet<>();
        this.updatedBy = updatedBy;
        this.updatedAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }

    public Set<Permission> getPermissions() { return permissions; }
    public void setPermissions(Set<Permission> permissions) { this.permissions = permissions; }

    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
