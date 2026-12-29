package com.agentshield.repository;

import com.agentshield.model.EmployeeRecord;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface EmployeeRecordRepository extends MongoRepository<EmployeeRecord, String> {
    List<EmployeeRecord> findByDepartmentIgnoreCase(String department);
}
