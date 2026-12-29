package com.agentshield.ai;

import com.agentshield.ai.LlmModels.ChatMessage;
import com.agentshield.ai.LlmModels.LlmResponse;
import com.agentshield.ai.LlmModels.ThreatClassification;
import com.agentshield.ai.LlmModels.ToolDeclaration;

import java.util.List;

public interface LlmProvider {

    String getProviderName();

    String getModelName();

    boolean isConfigured();

    LlmResponse generateWithTools(
            String systemInstruction,
            List<ChatMessage> conversation,
            List<ToolDeclaration> tools
    );

    ThreatClassification classifyThreat(String instruction, String untrustedContext);
}
