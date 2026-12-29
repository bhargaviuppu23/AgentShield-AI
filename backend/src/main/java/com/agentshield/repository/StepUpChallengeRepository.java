package com.agentshield.repository;

import com.agentshield.model.StepUpChallenge;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface StepUpChallengeRepository extends MongoRepository<StepUpChallenge, String> {
    List<StepUpChallenge> findBySessionIdOrderByCreatedAtDesc(String sessionId);
}
