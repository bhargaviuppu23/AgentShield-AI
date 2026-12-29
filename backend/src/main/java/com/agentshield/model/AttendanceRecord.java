package com.agentshield.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "attendance_records")
public class AttendanceRecord {

    @Id
    private String id;

    @Indexed
    private String employeeCode;

    private String employeeName;
    private String department;
    private String month; // e.g. 2026-12
    private int daysPresent;
    private int daysAbsent;
    private int approvedLeaves;
    private int lateArrivals;

    public AttendanceRecord() {}

    public AttendanceRecord(String employeeCode, String employeeName, String department, String month,
                            int daysPresent, int daysAbsent, int approvedLeaves, int lateArrivals) {
        this.employeeCode = employeeCode;
        this.employeeName = employeeName;
        this.department = department;
        this.month = month;
        this.daysPresent = daysPresent;
        this.daysAbsent = daysAbsent;
        this.approvedLeaves = approvedLeaves;
        this.lateArrivals = lateArrivals;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getEmployeeCode() { return employeeCode; }
    public void setEmployeeCode(String employeeCode) { this.employeeCode = employeeCode; }
    public String getEmployeeName() { return employeeName; }
    public void setEmployeeName(String employeeName) { this.employeeName = employeeName; }
    public String getDepartment() { return department; }
    public void setDepartment(String department) { this.department = department; }
    public String getMonth() { return month; }
    public void setMonth(String month) { this.month = month; }
    public int getDaysPresent() { return daysPresent; }
    public void setDaysPresent(int daysPresent) { this.daysPresent = daysPresent; }
    public int getDaysAbsent() { return daysAbsent; }
    public void setDaysAbsent(int daysAbsent) { this.daysAbsent = daysAbsent; }
    public int getApprovedLeaves() { return approvedLeaves; }
    public void setApprovedLeaves(int approvedLeaves) { this.approvedLeaves = approvedLeaves; }
    public int getLateArrivals() { return lateArrivals; }
    public void setLateArrivals(int lateArrivals) { this.lateArrivals = lateArrivals; }
}
