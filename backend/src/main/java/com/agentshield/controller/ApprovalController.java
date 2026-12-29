package com.agentshield.controller;

import com.agentshield.dto.ApprovalNoteRequest;
import com.agentshield.enums.ApprovalStatus;
import com.agentshield.model.ApprovalRequest;
import com.agentshield.security.SecurityUtils;
import com.agentshield.security.SessionSecurityGuard;
import com.agentshield.service.ApprovalService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/approvals")
@Tag(name = "Human Approval Centre", description = "Approval queue, expiry management, re-validation, and tool execution")
public class ApprovalController {

    private final ApprovalService approvalService;
    private final SessionSecurityGuard sessionGuard;

    public ApprovalController(ApprovalService approvalService, SessionSecurityGuard sessionGuard) {
        this.approvalService = approvalService;
        this.sessionGuard = sessionGuard;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "List approval requests (ADMIN sees all; analyst sees only own requested approvals)")
    public ResponseEntity<List<ApprovalRequest>> list(
            @RequestParam(required = false) ApprovalStatus status,
            Authentication auth
    ) {
        List<ApprovalRequest> all = approvalService.listAll(status);
        if (SecurityUtils.isAdmin(auth)) {
            return ResponseEntity.ok(all);
        }
        String email = auth.getName();
        return ResponseEntity.ok(all.stream()
                .filter(r -> r.getRequestedByUser() != null && r.getRequestedByUser().equalsIgnoreCase(email))
                .toList());
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "Inspect single approval request (ADMIN or requester only)")
    public ResponseEntity<ApprovalRequest> getById(@PathVariable String id, Authentication auth) {
        ApprovalRequest req = approvalService.getById(id);
        if (!SecurityUtils.isAdmin(auth)
                && (req.getRequestedByUser() == null || !req.getRequestedByUser().equalsIgnoreCase(auth.getName()))) {
            throw new AccessDeniedException("You do not have permission to view this approval request.");
        }
        return ResponseEntity.ok(req);
    }

    @PostMapping("/{id}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Approve pending tool call, re-validate permissions, and execute (ADMIN + fresh auth)")
    public ResponseEntity<Map<String, Object>> approve(
            @PathVariable String id,
            @Valid @RequestBody(required = false) ApprovalNoteRequest body,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        sessionGuard.requireFreshAuth(httpReq, "approve sensitive tool call");
        return ResponseEntity.ok(approvalService.approve(id, body != null ? body.getNote() : null, auth.getName()));
    }

    @PostMapping("/{id}/reject")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Reject pending tool call (ADMIN + fresh auth)")
    public ResponseEntity<ApprovalRequest> reject(
            @PathVariable String id,
            @Valid @RequestBody(required = false) ApprovalNoteRequest body,
            Authentication auth,
            HttpServletRequest httpReq
    ) {
        sessionGuard.requireFreshAuth(httpReq, "reject pending tool call");
        return ResponseEntity.ok(approvalService.reject(id, body != null ? body.getNote() : null, auth.getName()));
    }
}
