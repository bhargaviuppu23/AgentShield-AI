package com.agentshield.repository;

import com.agentshield.model.AttendanceRecord;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface AttendanceRecordRepository extends MongoRepository<AttendanceRecord, String> {
    List<AttendanceRecord> findByDepartmentIgnoreCase(String department);
    List<AttendanceRecord> findByMonth(String month);
    List<AttendanceRecord> findByDepartmentIgnoreCaseAndMonth(String department, String month);
}
