package com.agentshield.repository;

import com.agentshield.model.AgentPermissionRecord;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface AgentPermissionRepository extends MongoRepository<AgentPermissionRecord, String> {
    Optional<AgentPermissionRecord> findByAgentId(String agentId);
    void deleteByAgentId(String agentId);
}
