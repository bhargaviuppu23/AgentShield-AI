package com.agentshield.dto;

import jakarta.validation.constraints.Size;

public class ApprovalNoteRequest {
    @Size(max = 500, message = "Note must not exceed 500 characters")
    private String note;

    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }
}
