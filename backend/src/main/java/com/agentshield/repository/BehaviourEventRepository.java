package com.agentshield.repository;

import com.agentshield.model.BehaviourEvent;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface BehaviourEventRepository extends MongoRepository<BehaviourEvent, String> {
    List<BehaviourEvent> findAllByOrderByDetectedAtDesc();
    List<BehaviourEvent> findByAgentIdOrderByDetectedAtDesc(String agentId);
    long countByAcknowledgedFalse();
}
