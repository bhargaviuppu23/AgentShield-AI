package com.agentshield.repository;

import com.agentshield.enums.SessionStatus;
import com.agentshield.model.UserSession;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface UserSessionRepository extends MongoRepository<UserSession, String> {
    List<UserSession> findByUserIdOrderByCreatedAtDesc(String userId);
    List<UserSession> findByUserEmailIgnoreCaseOrderByCreatedAtDesc(String userEmail);
    List<UserSession> findByUserIdAndStatusIn(String userId, List<SessionStatus> statuses);
    List<UserSession> findByUserIdAndCreatedAtAfterOrderByCreatedAtDesc(String userId, Instant after);
    List<UserSession> findAllByOrderByCreatedAtDesc();
}
