package com.agentshield.dto;

import com.agentshield.enums.Permission;
import jakarta.validation.constraints.NotNull;

import java.util.Set;

public class UpdatePermissionsRequest {
    @NotNull(message = "Permissions list is required")
    private Set<Permission> permissions;

    public Set<Permission> getPermissions() { return permissions; }
    public void setPermissions(Set<Permission> permissions) { this.permissions = permissions; }
}
