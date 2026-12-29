package com.agentshield.repository;

import com.agentshield.model.SessionSecurityEvent;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface SessionSecurityEventRepository extends MongoRepository<SessionSecurityEvent, String> {
    List<SessionSecurityEvent> findAllByOrderByTimestampDesc();
    List<SessionSecurityEvent> findTop100ByOrderByTimestampDesc();
    List<SessionSecurityEvent> findByUserIdOrderByTimestampDesc(String userId);
    List<SessionSecurityEvent> findBySessionIdOrderByTimestampDesc(String sessionId);
    List<SessionSecurityEvent> findByUserEmailIgnoreCaseAndEventTypeAndTimestampAfter(
            String userEmail, String eventType, Instant after
    );
    List<SessionSecurityEvent> findBySessionIdAndEventTypeAndTimestampAfter(
            String sessionId, String eventType, Instant after
    );
}
