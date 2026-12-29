package com.agentshield.exception;

public class LlmUnavailableException extends RuntimeException {
    private final String provider;

    public LlmUnavailableException(String provider, String message) {
        super(message);
        this.provider = provider;
    }

    public String getProvider() {
        return provider;
    }
}
