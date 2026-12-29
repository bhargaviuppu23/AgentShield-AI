package com.agentshield.exception;

public class StepUpRequiredException extends RuntimeException {

    private final String code; // "STEP_UP_REQUIRED" | "FRESH_AUTH_REQUIRED"

    public StepUpRequiredException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
