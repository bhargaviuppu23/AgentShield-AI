package com.agentshield.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "financial_records")
public class FinancialRecord {

    @Id
    private String id;

    @Indexed
    private String fiscalPeriod; // e.g. Q4-2026
    private String department;
    private String category; // OPERATING_BUDGET | PAYROLL_SUMMARY | INFRASTRUCTURE | VENDOR_EXPENSE
    private double allocatedInrLakhs;
    private double spentInrLakhs;
    private String notes;

    public FinancialRecord() {}

    public FinancialRecord(String fiscalPeriod, String department, String category,
                           double allocatedInrLakhs, double spentInrLakhs, String notes) {
        this.fiscalPeriod = fiscalPeriod;
        this.department = department;
        this.category = category;
        this.allocatedInrLakhs = allocatedInrLakhs;
        this.spentInrLakhs = spentInrLakhs;
        this.notes = notes;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getFiscalPeriod() { return fiscalPeriod; }
    public void setFiscalPeriod(String fiscalPeriod) { this.fiscalPeriod = fiscalPeriod; }
    public String getDepartment() { return department; }
    public void setDepartment(String department) { this.department = department; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public double getAllocatedInrLakhs() { return allocatedInrLakhs; }
    public void setAllocatedInrLakhs(double allocatedInrLakhs) { this.allocatedInrLakhs = allocatedInrLakhs; }
    public double getSpentInrLakhs() { return spentInrLakhs; }
    public void setSpentInrLakhs(double spentInrLakhs) { this.spentInrLakhs = spentInrLakhs; }
    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }
}
