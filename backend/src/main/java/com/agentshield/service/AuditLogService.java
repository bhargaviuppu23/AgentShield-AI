package com.agentshield.service;

import com.agentshield.model.AuditLogEntry;
import com.agentshield.repository.AuditLogRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class AuditLogService {

    public static final String GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000";

    private final AuditLogRepository auditRepo;

    public AuditLogService(AuditLogRepository auditRepo) {
        this.auditRepo = auditRepo;
    }

    /**
     * Appends a SHA-256 hash-chained tamper-evident audit entry.
     * Note: Detects post-hoc modifications to stored records; does not provide hardware/WORM immutability.
     */
    public synchronized AuditLogEntry append(
            String userId,
            String agentId,
            String sessionId,
            String executionId,
            String eventType,
            int riskScore,
            String securityDecision,
            String evidence,
            String toolId,
            String executionStatus
    ) {
        AuditLogEntry prev = auditRepo.findTopByOrderBySequenceNumberDesc().orElse(null);
        long nextSeq = prev == null ? 1L : prev.getSequenceNumber() + 1L;
        String prevHash = prev == null ? GENESIS_HASH : prev.getRecordHash();

        AuditLogEntry entry = new AuditLogEntry();
        entry.setSequenceNumber(nextSeq);
        entry.setUserId(safe(userId));
        entry.setAgentId(safe(agentId));
        entry.setSessionId(safe(sessionId));
        entry.setExecutionId(safe(executionId));
        entry.setEventType(safe(eventType));
        entry.setRiskScore(riskScore);
        entry.setSecurityDecision(safe(securityDecision));
        entry.setEvidence(safe(evidence));
        entry.setToolId(safe(toolId));
        entry.setExecutionStatus(safe(executionStatus));
        entry.setTimestamp(Instant.now());
        entry.setPreviousHash(prevHash);
        entry.setRecordHash(computeHash(entry));

        return auditRepo.save(entry);
    }

    public List<AuditLogEntry> listRecent() {
        return auditRepo.findTop100ByOrderBySequenceNumberDesc();
    }

    public Map<String, Object> verifyChainIntegrity() {
        List<AuditLogEntry> entries = auditRepo.findAllByOrderBySequenceNumberAsc();
        String expectedPrev = GENESIS_HASH;
        long expectedSeq = 1L;

        for (AuditLogEntry e : entries) {
            if (e.getSequenceNumber() != expectedSeq) {
                return result(false, entries.size(), e.getSequenceNumber(),
                        "Sequence gap detected: expected #" + expectedSeq + " but found #" + e.getSequenceNumber());
            }
            if (!expectedPrev.equals(e.getPreviousHash())) {
                return result(false, entries.size(), e.getSequenceNumber(),
                        "Previous-hash mismatch at entry #" + e.getSequenceNumber() + " (possible deletion or reordering).");
            }
            String recomputed = computeHash(e);
            if (!recomputed.equals(e.getRecordHash())) {
                return result(false, entries.size(), e.getSequenceNumber(),
                        "Record SHA-256 hash mismatch at entry #" + e.getSequenceNumber() + " (possible tampering).");
            }
            expectedPrev = e.getRecordHash();
            expectedSeq++;
        }

        return result(true, entries.size(), null,
                entries.isEmpty()
                        ? "Audit chain is empty (valid genesis state)."
                        : "SHA-256 hash chain verified intact across all " + entries.size() + " record(s).");
    }

    public String computeHash(AuditLogEntry e) {
        String canonical = e.getSequenceNumber() + "|"
                + safe(e.getUserId()) + "|"
                + safe(e.getAgentId()) + "|"
                + safe(e.getSessionId()) + "|"
                + safe(e.getExecutionId()) + "|"
                + safe(e.getEventType()) + "|"
                + e.getRiskScore() + "|"
                + safe(e.getSecurityDecision()) + "|"
                + safe(e.getEvidence()) + "|"
                + safe(e.getToolId()) + "|"
                + safe(e.getExecutionStatus()) + "|"
                + (e.getTimestamp() != null ? e.getTimestamp().toEpochMilli() : 0L) + "|"
                + safe(e.getPreviousHash());
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(canonical.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 digest unavailable", ex);
        }
    }

    private Map<String, Object> result(boolean valid, int total, Long brokenAt, String message) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", valid);
        out.put("totalEntries", total);
        out.put("brokenAtSequence", brokenAt);
        out.put("algorithm", "SHA-256 Hash Chain");
        out.put("message", message);
        out.put("guaranteeNote", "Tamper-evident hash chain detects modification/deletion of stored audit logs; does not claim external WORM/blockchain immutability.");
        return out;
    }

    private String safe(String v) {
        return v == null ? "" : v;
    }
}
