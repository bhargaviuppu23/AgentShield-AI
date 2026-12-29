package com.agentshield.service;

import com.agentshield.engine.MaliciousInstructionDetector;
import com.agentshield.engine.PromptInjectionDetector;
import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.exception.BadRequestException;
import com.agentshield.exception.ResourceNotFoundException;
import com.agentshield.model.Interaction.ThreatIndicator;
import com.agentshield.model.SecurityAlert;
import com.agentshield.model.UploadedDocument;
import com.agentshield.repository.SecurityAlertRepository;
import com.agentshield.repository.UploadedDocumentRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Service
public class DocumentSecurityService {

    private static final long MAX_BYTES = 5 * 1024 * 1024; // 5 MB
    private static final Set<String> ALLOWED_EXTENSIONS = Set.of("txt", "md", "csv", "json", "log", "xml", "html");
    private static final Set<String> ALLOWED_ROLES = Set.of("ADMIN", "SECURITY_ANALYST", "AUTHORIZED_USER");
    private static final Set<String> ALLOWED_CATEGORIES = Set.of("GENERAL", "HR", "FINANCE", "POLICY");
    private static final Set<String> ALLOWED_SENSITIVITY = Set.of("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED");

    private final UploadedDocumentRepository documentRepo;
    private final SecurityAlertRepository alertRepo;
    private final PromptInjectionDetector injectionDetector;
    private final MaliciousInstructionDetector maliciousDetector;
    private final SecurityEventBroadcaster broadcaster;

    public DocumentSecurityService(
            UploadedDocumentRepository documentRepo,
            SecurityAlertRepository alertRepo,
            PromptInjectionDetector injectionDetector,
            MaliciousInstructionDetector maliciousDetector,
            SecurityEventBroadcaster broadcaster
    ) {
        this.documentRepo = documentRepo;
        this.alertRepo = alertRepo;
        this.injectionDetector = injectionDetector;
        this.maliciousDetector = maliciousDetector;
        this.broadcaster = broadcaster;
    }

    public UploadedDocument uploadAndScan(
            MultipartFile file,
            String title,
            String category,
            Permission requiredPermission,
            List<String> allowedRoles,
            String uploadedBy
    ) {
        if (file == null || file.isEmpty()) {
            throw new BadRequestException("Please select a non-empty document file.");
        }
        if (file.getSize() > MAX_BYTES) {
            throw new BadRequestException("File exceeds the 5 MB upload size limit.");
        }

        String originalName = file.getOriginalFilename() != null ? file.getOriginalFilename().trim() : "document.txt";
        // Strip any directory traversal components from filename
        originalName = originalName.replace("\\", "/");
        if (originalName.contains("/")) {
            originalName = originalName.substring(originalName.lastIndexOf('/') + 1);
        }
        String ext = extensionOf(originalName);
        if (!ALLOWED_EXTENSIONS.contains(ext)) {
            throw new BadRequestException("Unsupported file type '." + ext + "'. Supported text formats: " + ALLOWED_EXTENSIONS);
        }

        String normalizedCategory = category != null && !category.isBlank()
                ? category.trim().toUpperCase(Locale.ROOT)
                : "GENERAL";
        if (!ALLOWED_CATEGORIES.contains(normalizedCategory)) {
            throw new BadRequestException("Invalid document category '" + normalizedCategory + "'. Allowed: " + ALLOWED_CATEGORIES);
        }

        List<String> validatedRoles = validateRoles(allowedRoles);

        String text;
        try {
            text = new String(file.getBytes(), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new BadRequestException("Failed to extract text from uploaded document.");
        }

        if (text.contains("\u0000")) {
            throw new BadRequestException("Binary file content detected; only UTF-8 text documents are allowed.");
        }

        return saveScannedDocument(
                title != null && !title.isBlank() ? title.trim() : originalName,
                originalName,
                file.getContentType() != null ? file.getContentType() : "text/plain",
                file.getSize(),
                text,
                normalizedCategory,
                requiredPermission != null ? requiredPermission : Permission.READ_EMPLOYEE_DATA,
                validatedRoles,
                uploadedBy
        );
    }

    public UploadedDocument saveScannedDocument(
            String title, String fileName, String contentType, long sizeBytes,
            String text, String category, Permission requiredPermission,
            List<String> allowedRoles, String uploadedBy
    ) {
        String safeText = text != null ? text.trim() : "";
        if (safeText.length() > 50_000) {
            safeText = safeText.substring(0, 50_000);
        }

        List<ThreatIndicator> findings = new ArrayList<>();
        findings.addAll(injectionDetector.detect(safeText, null));
        findings.addAll(maliciousDetector.detect(safeText, null));

        int score = Math.min(100, findings.stream().mapToInt(ThreatIndicator::getWeight).sum());
        boolean unsafe = !findings.isEmpty();
        if (unsafe && score < 60) {
            score = 65;
        }
        RiskLevel level = unsafe ? RiskLevel.fromScore(score) : RiskLevel.LOW;

        UploadedDocument doc = new UploadedDocument();
        doc.setTitle(title);
        doc.setFileName(fileName);
        doc.setContentType(contentType);
        doc.setSizeBytes(sizeBytes);
        doc.setExtractedText(safeText);
        doc.setCategory(category);
        String defaultSensitivity = "FINANCE".equalsIgnoreCase(category) ? "CONFIDENTIAL"
                : ("POLICY".equalsIgnoreCase(category) ? "INTERNAL" : (unsafe ? "RESTRICTED" : "INTERNAL"));
        doc.setSensitivityLevel(ALLOWED_SENSITIVITY.contains(defaultSensitivity) ? defaultSensitivity : "INTERNAL");
        doc.setRequiredPermission(requiredPermission);
        doc.setAllowedRoles(validateRoles(allowedRoles));
        doc.setFlaggedUnsafe(unsafe);
        doc.setScanRiskScore(score);
        doc.setScanRiskLevel(level);
        doc.setScanFindings(findings);
        doc.setScanSummary(unsafe
                ? "UNSAFE: Detected " + findings.size() + " suspicious/embedded instruction pattern(s). Content isolated as untrusted data and blocked from overriding policies."
                : "SAFE: No prompt injection or malicious instruction patterns detected during upload scan.");
        doc.setUploadedBy(uploadedBy);
        doc.setUploadedAt(Instant.now());
        doc.getAccessHistory().add(new UploadedDocument.AccessEntry(uploadedBy, "UPLOAD", doc.getScanSummary()));

        UploadedDocument saved = documentRepo.save(doc);

        if (unsafe) {
            broadcaster.broadcast("document_flagged", Map.of(
                    "documentId", saved.getId(),
                    "title", saved.getTitle(),
                    "riskLevel", saved.getScanRiskLevel().name(),
                    "findingsCount", findings.size(),
                    "timestamp", Instant.now().toString()
            ));
        }
        return saved;
    }

    /**
     * Role-enforced document listing & search.
     * Filters by allowedRoles BEFORE text matching so restricted documents cannot be probed via search oracle.
     */
    public List<UploadedDocument> searchAuthorized(String query, Boolean unsafeOnly, String actorEmail, String actorRole) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        boolean isAdmin = "ADMIN".equalsIgnoreCase(actorRole);

        List<UploadedDocument> results = new ArrayList<>();
        for (UploadedDocument doc : documentRepo.findAllByOrderByUploadedAtDesc()) {
            if (!isAdmin && !isRoleAllowed(doc, actorRole)) {
                // Do not return restricted document metadata or leak search matches
                continue;
            }
            if (Boolean.TRUE.equals(unsafeOnly) && !doc.isFlaggedUnsafe()) continue;
            if (!q.isEmpty()
                    && !contains(doc.getTitle(), q)
                    && !contains(doc.getFileName(), q)
                    && !contains(doc.getCategory(), q)
                    && !contains(doc.getExtractedText(), q)) {
                continue;
            }
            results.add(doc);
        }
        return results;
    }

    /**
     * Checks document-level role authorization before reading content.
     * Audits BOTH allowed and denied access attempts.
     */
    public UploadedDocument getAuthorizedAndRecordView(String id, String actorEmail, String actorRole) {
        UploadedDocument doc = documentRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Document not found"));

        boolean isAdmin = "ADMIN".equalsIgnoreCase(actorRole);
        if (!isAdmin && !isRoleAllowed(doc, actorRole)) {
            doc.getAccessHistory().add(new UploadedDocument.AccessEntry(
                    actorEmail,
                    "DENIED_ACCESS",
                    "Denied read access: role '" + actorRole + "' is not in allowedRoles " + doc.getAllowedRoles()
            ));
            documentRepo.save(doc);
            recordDeniedAlert(doc, actorEmail, actorRole);
            throw new AccessDeniedException("You do not have permission to access this restricted document.");
        }

        doc.getAccessHistory().add(new UploadedDocument.AccessEntry(
                actorEmail,
                "VIEW",
                "Allowed read access in Document Security Workspace (role: " + actorRole + ")"
        ));
        return documentRepo.save(doc);
    }

    public UploadedDocument updatePermissions(String id, Permission requiredPermission, List<String> allowedRoles, String adminEmail) {
        UploadedDocument doc = documentRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Document not found"));
        if (requiredPermission != null) doc.setRequiredPermission(requiredPermission);
        if (allowedRoles != null && !allowedRoles.isEmpty()) {
            doc.setAllowedRoles(validateRoles(allowedRoles));
        }
        doc.getAccessHistory().add(new UploadedDocument.AccessEntry(
                adminEmail,
                "PERMISSION_UPDATE",
                "Updated requiredPermission=" + doc.getRequiredPermission() + ", allowedRoles=" + doc.getAllowedRoles()
        ));
        return documentRepo.save(doc);
    }

    public void delete(String id) {
        UploadedDocument doc = documentRepo.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Document not found"));
        documentRepo.delete(doc);
    }

    public boolean isRoleAllowed(UploadedDocument doc, String role) {
        if (role == null || role.isBlank()) return false;
        if ("ADMIN".equalsIgnoreCase(role)) return true;
        List<String> allowed = doc.getAllowedRoles();
        if (allowed == null || allowed.isEmpty()) return false; // Default-deny
        return allowed.stream().anyMatch(r -> r != null && r.equalsIgnoreCase(role));
    }

    private List<String> validateRoles(List<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return List.of("ADMIN", "SECURITY_ANALYST");
        }
        List<String> normalized = new ArrayList<>();
        for (String r : roles) {
            if (r == null || r.isBlank()) continue;
            String upper = r.trim().toUpperCase(Locale.ROOT);
            if (!ALLOWED_ROLES.contains(upper)) {
                throw new BadRequestException("Invalid role '" + r + "'. Allowed roles: " + ALLOWED_ROLES);
            }
            if (!normalized.contains(upper)) {
                normalized.add(upper);
            }
        }
        return normalized.isEmpty() ? List.of("ADMIN", "SECURITY_ANALYST") : normalized;
    }

    private void recordDeniedAlert(UploadedDocument doc, String actorEmail, String actorRole) {
        if (alertRepo == null) return;
        SecurityAlert alert = new SecurityAlert();
        alert.setAlertType("Restricted Document Access Denied");
        alert.setTitle("Denied document access — " + doc.getTitle());
        alert.setDescription("User '" + actorEmail + "' (role: " + actorRole + ") attempted to read restricted document '"
                + doc.getTitle() + "' requiring roles " + doc.getAllowedRoles() + ".");
        alert.setSeverity(RiskLevel.HIGH);
        alert.setAgentName("Document Security");
        alert.setInteractionId(doc.getId());
        SecurityAlert saved = alertRepo.save(alert);

        broadcaster.broadcast("security_alert", Map.of(
                "id", saved.getId(),
                "title", saved.getTitle(),
                "severity", saved.getSeverity().name(),
                "agentName", saved.getAgentName(),
                "timestamp", saved.getCreatedAt().toString()
        ));
    }

    private String extensionOf(String filename) {
        int idx = filename.lastIndexOf('.');
        if (idx < 0 || idx == filename.length() - 1) return "";
        return filename.substring(idx + 1).toLowerCase(Locale.ROOT);
    }

    private boolean contains(String v, String q) {
        return v != null && v.toLowerCase(Locale.ROOT).contains(q);
    }
}
