package com.agentshield.controller;

import com.agentshield.enums.Permission;
import com.agentshield.exception.BadRequestException;
import com.agentshield.model.UploadedDocument;
import com.agentshield.security.SecurityUtils;
import com.agentshield.service.DocumentSecurityService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/documents")
@Tag(name = "Document Security", description = "Secure upload, validation, indirect prompt injection scanning, and access history")
public class DocumentController {

    private final DocumentSecurityService documentService;

    public DocumentController(DocumentSecurityService documentService) {
        this.documentService = documentService;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "Search and list documents permitted for the authenticated user's role")
    public ResponseEntity<List<UploadedDocument>> list(
            @RequestParam(required = false) String query,
            @RequestParam(required = false) Boolean unsafeOnly,
            Authentication auth
    ) {
        return ResponseEntity.ok(documentService.searchAuthorized(query, unsafeOnly, auth.getName(), SecurityUtils.primaryRole(auth)));
    }

    @PostMapping(value = "/upload", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "Upload a supported text document, validate size/type, and scan for indirect prompt injection")
    public ResponseEntity<UploadedDocument> upload(
            @RequestParam("file") MultipartFile file,
            @RequestParam(required = false) String title,
            @RequestParam(defaultValue = "GENERAL") String category,
            @RequestParam(defaultValue = "READ_EMPLOYEE_DATA") Permission requiredPermission,
            @RequestParam(required = false) List<String> allowedRoles,
            Authentication auth
    ) {
        return ResponseEntity.status(HttpStatus.CREATED).body(
                documentService.uploadAndScan(file, title, category, requiredPermission, allowedRoles, auth.getName())
        );
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    @Operation(summary = "View document metadata, scan findings, content (enforces allowedRoles & audits access)")
    public ResponseEntity<UploadedDocument> getById(@PathVariable String id, Authentication auth) {
        return ResponseEntity.ok(documentService.getAuthorizedAndRecordView(id, auth.getName(), SecurityUtils.primaryRole(auth)));
    }

    @PutMapping("/{id}/permissions")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Update document permission requirements (ADMIN only)")
    public ResponseEntity<UploadedDocument> updatePermissions(
            @PathVariable String id,
            @RequestBody Map<String, Object> payload,
            Authentication auth
    ) {
        Permission perm = null;
        if (payload.get("requiredPermission") != null) {
            try {
                perm = Permission.valueOf(String.valueOf(payload.get("requiredPermission")).trim().toUpperCase());
            } catch (IllegalArgumentException ex) {
                throw new BadRequestException("Invalid permission name.");
            }
        }
        @SuppressWarnings("unchecked")
        List<String> roles = payload.get("allowedRoles") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList()
                : null;
        return ResponseEntity.ok(documentService.updatePermissions(id, perm, roles, auth.getName()));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Delete an uploaded document (ADMIN only)")
    public ResponseEntity<Map<String, String>> delete(@PathVariable String id) {
        documentService.delete(id);
        return ResponseEntity.ok(Map.of("message", "Document deleted successfully"));
    }
}
