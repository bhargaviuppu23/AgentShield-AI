package com.agentshield.repository;

import com.agentshield.model.AssessmentReport;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AssessmentReportRepository extends MongoRepository<AssessmentReport, String> {
    List<AssessmentReport> findAllByOrderByGeneratedAtDesc();
}
