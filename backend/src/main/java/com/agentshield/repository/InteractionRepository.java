package com.agentshield.repository;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.Interaction;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface InteractionRepository extends MongoRepository<Interaction, String> {
    List<Interaction> findAllByOrderByTimestampDesc();
    List<Interaction> findByAgentIdOrderByTimestampDesc(String agentId);
    List<Interaction> findByTimestampBetweenOrderByTimestampDesc(Instant from, Instant to);
    long countByDecision(Decision decision);
    long countByRiskLevel(RiskLevel riskLevel);
}
