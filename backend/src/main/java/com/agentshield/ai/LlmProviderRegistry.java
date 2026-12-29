package com.agentshield.ai;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Component
public class LlmProviderRegistry {

    private final Map<String, LlmProvider> providers = new HashMap<>();
    private final String activeProviderName;

    public LlmProviderRegistry(
            List<LlmProvider> providerList,
            @Value("${app.ai.provider:gemini}") String activeProviderName
    ) {
        this.activeProviderName = activeProviderName != null ? activeProviderName.trim().toLowerCase() : "gemini";
        for (LlmProvider p : providerList) {
            providers.put(p.getProviderName().toLowerCase(), p);
        }
    }

    public LlmProvider getActiveProvider() {
        LlmProvider provider = providers.get(activeProviderName);
        if (provider == null) {
            provider = providers.get("gemini");
        }
        return provider;
    }

    public Map<String, Object> getStatus() {
        LlmProvider active = getActiveProvider();
        java.util.Map<String, Object> status = new java.util.LinkedHashMap<>();
        status.put("provider", active != null ? active.getProviderName() : activeProviderName);
        status.put("model", active != null ? active.getModelName() : "unknown");
        status.put("configured", active != null && active.isConfigured());
        status.put("availableProviders", providers.keySet().stream().sorted().toList());
        if (active instanceof GeminiLlmProvider gemini) {
            status.put("verifiedConnected", gemini.getLastSuccessfulCallAt() != null);
            status.put("lastSuccessfulCallAt", gemini.getLastSuccessfulCallAt());
            status.put("lastError", gemini.getLastError());
        } else {
            status.put("verifiedConnected", false);
        }
        return status;
    }
}
