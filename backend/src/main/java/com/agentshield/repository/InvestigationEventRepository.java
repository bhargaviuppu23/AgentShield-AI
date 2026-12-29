package com.agentshield.repository;

import com.agentshield.model.InvestigationEvent;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface InvestigationEventRepository extends MongoRepository<InvestigationEvent, String> {
    List<InvestigationEvent> findAllByOrderByTimestampDesc();
    List<InvestigationEvent> findByTraceIdOrderBySequenceAscTimestampAsc(String traceId);
    List<InvestigationEvent> findByAgentIdOrderByTimestampDesc(String agentId);
}
