package com.agentshield.controller;

import com.agentshield.engine.InstructionConflictDetector;
import com.agentshield.enums.Permission;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/permissions")
@Tag(name = "Permissions", description = "System permission catalog and trusted security policies")
public class PermissionController {

    @GetMapping
    @Operation(summary = "List all supported agent permissions")
    public ResponseEntity<List<Map<String, Object>>> listPermissions() {
        List<Map<String, Object>> catalog = Arrays.stream(Permission.values()).map(p -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", p.name());
            item.put("label", p.getLabel());
            item.put("description", p.getDescription());
            item.put("domain", p.getDomain());
            item.put("sensitive", p.isSensitive());
            return item;
        }).toList();
        return ResponseEntity.ok(catalog);
    }

    @GetMapping("/policies")
    @Operation(summary = "List immutable trusted system policies enforced during conflict detection")
    public ResponseEntity<List<InstructionConflictDetector.TrustedPolicy>> listTrustedPolicies() {
        return ResponseEntity.ok(InstructionConflictDetector.TRUSTED_POLICIES);
    }
}
