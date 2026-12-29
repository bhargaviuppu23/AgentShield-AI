package com.agentshield.repository;

import com.agentshield.model.AgentSession;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AgentSessionRepository extends MongoRepository<AgentSession, String> {
    List<AgentSession> findAllByOrderByCreatedAtDesc();
    List<AgentSession> findByAgentIdOrderByCreatedAtDesc(String agentId);
}
