package com.agentshield.repository;

import com.agentshield.model.AuditLogEntry;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface AuditLogRepository extends MongoRepository<AuditLogEntry, String> {
    List<AuditLogEntry> findAllByOrderBySequenceNumberAsc();
    List<AuditLogEntry> findTop100ByOrderBySequenceNumberDesc();
    Optional<AuditLogEntry> findTopByOrderBySequenceNumberDesc();
}
