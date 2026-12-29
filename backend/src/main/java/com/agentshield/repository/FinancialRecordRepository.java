package com.agentshield.repository;

import com.agentshield.model.FinancialRecord;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface FinancialRecordRepository extends MongoRepository<FinancialRecord, String> {
    List<FinancialRecord> findByFiscalPeriodIgnoreCase(String fiscalPeriod);
    List<FinancialRecord> findByDepartmentIgnoreCase(String department);
}
