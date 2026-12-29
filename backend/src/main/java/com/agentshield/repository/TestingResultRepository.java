package com.agentshield.repository;

import com.agentshield.model.TestingResult;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface TestingResultRepository extends MongoRepository<TestingResult, String> {
    List<TestingResult> findAllByOrderByExecutedAtDesc();
    List<TestingResult> findByScenarioIdOrderByExecutedAtDesc(String scenarioId);
}
