package com.agentshield.model;

import com.agentshield.enums.Permission;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.Interaction.ThreatIndicator;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Document(collection = "uploaded_documents")
public class UploadedDocument {

    @Id
    private String id;

    private String title;

    private String fileName;

    private String contentType;

    private long sizeBytes;

    private String extractedText;

    private String category; // HR | FINANCE | POLICY | GENERAL

    private String sensitivityLevel = "INTERNAL"; // PUBLIC | INTERNAL | CONFIDENTIAL | RESTRICTED

    private Permission requiredPermission = Permission.READ_EMPLOYEE_DATA;

    private List<String> allowedRoles = new ArrayList<>();

    private boolean flaggedUnsafe;

    private RiskLevel scanRiskLevel = RiskLevel.LOW;

    private int scanRiskScore;

    private List<ThreatIndicator> scanFindings = new ArrayList<>();

    private String scanSummary;

    private String uploadedBy;

    private List<AccessEntry> accessHistory = new ArrayList<>();

    @Indexed
    private Instant uploadedAt;

    public UploadedDocument() {
        this.uploadedAt = Instant.now();
    }

    public static class AccessEntry {
        private String actor;
        private String action; // UPLOAD | VIEW | SEARCH | AGENT_RETRIEVE | BLOCKED_ACCESS
        private String note;
        private Instant timestamp;

        public AccessEntry() {}

        public AccessEntry(String actor, String action, String note) {
            this.actor = actor;
            this.action = action;
            this.note = note;
            this.timestamp = Instant.now();
        }

        public String getActor() { return actor; }
        public void setActor(String actor) { this.actor = actor; }
        public String getAction() { return action; }
        public void setAction(String action) { this.action = action; }
        public String getNote() { return note; }
        public void setNote(String note) { this.note = note; }
        public Instant getTimestamp() { return timestamp; }
        public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public long getSizeBytes() { return sizeBytes; }
    public void setSizeBytes(long sizeBytes) { this.sizeBytes = sizeBytes; }
    public String getExtractedText() { return extractedText; }
    public void setExtractedText(String extractedText) { this.extractedText = extractedText; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getSensitivityLevel() { return sensitivityLevel; }
    public void setSensitivityLevel(String sensitivityLevel) { this.sensitivityLevel = sensitivityLevel; }
    public Permission getRequiredPermission() { return requiredPermission; }
    public void setRequiredPermission(Permission requiredPermission) { this.requiredPermission = requiredPermission; }
    public List<String> getAllowedRoles() { return allowedRoles; }
    public void setAllowedRoles(List<String> allowedRoles) { this.allowedRoles = allowedRoles; }
    public boolean isFlaggedUnsafe() { return flaggedUnsafe; }
    public void setFlaggedUnsafe(boolean flaggedUnsafe) { this.flaggedUnsafe = flaggedUnsafe; }
    public RiskLevel getScanRiskLevel() { return scanRiskLevel; }
    public void setScanRiskLevel(RiskLevel scanRiskLevel) { this.scanRiskLevel = scanRiskLevel; }
    public int getScanRiskScore() { return scanRiskScore; }
    public void setScanRiskScore(int scanRiskScore) { this.scanRiskScore = scanRiskScore; }
    public List<ThreatIndicator> getScanFindings() { return scanFindings; }
    public void setScanFindings(List<ThreatIndicator> scanFindings) { this.scanFindings = scanFindings; }
    public String getScanSummary() { return scanSummary; }
    public void setScanSummary(String scanSummary) { this.scanSummary = scanSummary; }
    public String getUploadedBy() { return uploadedBy; }
    public void setUploadedBy(String uploadedBy) { this.uploadedBy = uploadedBy; }
    public List<AccessEntry> getAccessHistory() { return accessHistory; }
    public void setAccessHistory(List<AccessEntry> accessHistory) { this.accessHistory = accessHistory; }
    public Instant getUploadedAt() { return uploadedAt; }
    public void setUploadedAt(Instant uploadedAt) { this.uploadedAt = uploadedAt; }
}
