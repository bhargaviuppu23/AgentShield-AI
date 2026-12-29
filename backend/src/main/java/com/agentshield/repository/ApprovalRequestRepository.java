package com.agentshield.repository;

import com.agentshield.enums.ApprovalStatus;
import com.agentshield.model.ApprovalRequest;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface ApprovalRequestRepository extends MongoRepository<ApprovalRequest, String> {
    List<ApprovalRequest> findAllByOrderByCreatedAtDesc();
    List<ApprovalRequest> findByStatusOrderByCreatedAtDesc(ApprovalStatus status);
    long countByStatus(ApprovalStatus status);
}
