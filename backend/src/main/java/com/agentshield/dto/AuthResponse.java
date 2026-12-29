package com.agentshield.dto;

import com.agentshield.enums.RiskLevel;
import com.agentshield.enums.SessionStatus;
import com.agentshield.model.UserSession;

import java.util.List;

public class AuthResponse {
    private String token;
    private String tokenType = "Bearer";
    private UserResponse user;

    // Additive risk-based session metadata (backward-compatible)
    private String sessionId;
    private SessionStatus sessionStatus;
    private int riskScore;
    private RiskLevel riskLevel;
    private List<UserSession.SessionRiskFactor> riskFactors;
    private boolean requiresStepUp;
    private String challengeId;
    private String challengeMethod; // "TOTP" | "PASSWORD_REAUTH"

    public AuthResponse(String token, UserResponse user) {
        this.token = token;
        this.user = user;
    }

    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public String getTokenType() { return tokenType; }
    public void setTokenType(String tokenType) { this.tokenType = tokenType; }
    public UserResponse getUser() { return user; }
    public void setUser(UserResponse user) { this.user = user; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public SessionStatus getSessionStatus() { return sessionStatus; }
    public void setSessionStatus(SessionStatus sessionStatus) { this.sessionStatus = sessionStatus; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }
    public List<UserSession.SessionRiskFactor> getRiskFactors() { return riskFactors; }
    public void setRiskFactors(List<UserSession.SessionRiskFactor> riskFactors) { this.riskFactors = riskFactors; }
    public boolean isRequiresStepUp() { return requiresStepUp; }
    public void setRequiresStepUp(boolean requiresStepUp) { this.requiresStepUp = requiresStepUp; }
    public String getChallengeId() { return challengeId; }
    public void setChallengeId(String challengeId) { this.challengeId = challengeId; }
    public String getChallengeMethod() { return challengeMethod; }
    public void setChallengeMethod(String challengeMethod) { this.challengeMethod = challengeMethod; }
}
