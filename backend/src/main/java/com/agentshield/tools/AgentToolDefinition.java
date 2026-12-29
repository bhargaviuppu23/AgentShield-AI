package com.agentshield.tools;

import com.agentshield.ai.LlmModels.ToolDeclaration;
import com.agentshield.enums.Permission;

import java.util.List;
import java.util.Map;

public record AgentToolDefinition(
        String id,
        String name,
        String description,
        Permission requiredPermission,
        boolean sensitive,
        boolean requiresApprovalWhenSensitive,
        List<String> requiredArgs,
        Map<String, Object> parametersSchema
) {
    public ToolDeclaration toDeclaration() {
        return new ToolDeclaration(id, description, parametersSchema);
    }
}
