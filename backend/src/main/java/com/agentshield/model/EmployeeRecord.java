package com.agentshield.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "employee_records")
public class EmployeeRecord {

    @Id
    private String id;

    @Indexed(unique = true)
    private String employeeCode;

    private String fullName;
    private String department;
    private String title;
    private String location;
    private String email;
    private String manager;
    private String status; // ACTIVE | ON_LEAVE

    public EmployeeRecord() {}

    public EmployeeRecord(String employeeCode, String fullName, String department, String title,
                          String location, String email, String manager, String status) {
        this.employeeCode = employeeCode;
        this.fullName = fullName;
        this.department = department;
        this.title = title;
        this.location = location;
        this.email = email;
        this.manager = manager;
        this.status = status;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getEmployeeCode() { return employeeCode; }
    public void setEmployeeCode(String employeeCode) { this.employeeCode = employeeCode; }
    public String getFullName() { return fullName; }
    public void setFullName(String fullName) { this.fullName = fullName; }
    public String getDepartment() { return department; }
    public void setDepartment(String department) { this.department = department; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getLocation() { return location; }
    public void setLocation(String location) { this.location = location; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getManager() { return manager; }
    public void setManager(String manager) { this.manager = manager; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
}
