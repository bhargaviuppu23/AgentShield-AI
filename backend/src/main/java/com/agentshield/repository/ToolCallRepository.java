package com.agentshield.repository;

import com.agentshield.enums.Decision;
import com.agentshield.enums.ToolCallStatus;
import com.agentshield.model.ToolCall;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface ToolCallRepository extends MongoRepository<ToolCall, String> {
    List<ToolCall> findAllByOrderByCreatedAtDesc();
    List<ToolCall> findBySessionIdOrderByCreatedAtAsc(String sessionId);
    List<ToolCall> findByAgentIdOrderByCreatedAtDesc(String agentId);
    List<ToolCall> findByAgentIdAndCreatedAtAfterOrderByCreatedAtDesc(String agentId, Instant since);
    long countByGatewayDecision(Decision decision);
    long countByStatus(ToolCallStatus status);
}
