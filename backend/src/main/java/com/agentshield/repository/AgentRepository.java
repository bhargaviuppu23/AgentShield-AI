package com.agentshield.repository;

import com.agentshield.model.Agent;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.Optional;

public interface AgentRepository extends MongoRepository<Agent, String> {
    Optional<Agent> findByNameIgnoreCase(String name);
    boolean existsByNameIgnoreCase(String name);
}
