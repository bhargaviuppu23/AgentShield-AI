package com.agentshield.repository;

import com.agentshield.model.ToolExecutionResult;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface ToolExecutionResultRepository extends MongoRepository<ToolExecutionResult, String> {
    List<ToolExecutionResult> findAllByOrderByExecutedAtDesc();
    List<ToolExecutionResult> findBySessionIdOrderByExecutedAtAsc(String sessionId);
    List<ToolExecutionResult> findByToolCallId(String toolCallId);
}
