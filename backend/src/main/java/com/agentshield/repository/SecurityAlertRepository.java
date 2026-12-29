package com.agentshield.repository;

import com.agentshield.enums.AlertStatus;
import com.agentshield.model.SecurityAlert;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface SecurityAlertRepository extends MongoRepository<SecurityAlert, String> {
    List<SecurityAlert> findAllByOrderByCreatedAtDesc();
    List<SecurityAlert> findByStatusOrderByCreatedAtDesc(AlertStatus status);
    List<SecurityAlert> findByAgentIdOrderByCreatedAtDesc(String agentId);
    long countByStatus(AlertStatus status);
}
