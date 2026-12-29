package com.agentshield.dto;

import java.time.Instant;

public class ReportGenerateRequest {
    private String title;
    private Instant fromDate;
    private Instant toDate;
    private String dateRangeLabel;

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public Instant getFromDate() { return fromDate; }
    public void setFromDate(Instant fromDate) { this.fromDate = fromDate; }

    public Instant getToDate() { return toDate; }
    public void setToDate(Instant toDate) { this.toDate = toDate; }

    public String getDateRangeLabel() { return dateRangeLabel; }
    public void setDateRangeLabel(String dateRangeLabel) { this.dateRangeLabel = dateRangeLabel; }
}
