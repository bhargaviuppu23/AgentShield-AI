package com.agentshield.repository;

import com.agentshield.model.AttackChainIncident;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AttackChainIncidentRepository extends MongoRepository<AttackChainIncident, String> {
    List<AttackChainIncident> findAllByOrderByDetectedAtDesc();
    boolean existsBySessionIdAndChainType(String sessionId, String chainType);
}
