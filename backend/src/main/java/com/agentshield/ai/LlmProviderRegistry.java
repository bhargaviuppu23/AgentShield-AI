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
        return Map.of(
                "provider", active != null ? active.getProviderName() : activeProviderName,
                "model", active != null ? active.getModelName() : "unknown",
                "configured", active != null && active.isConfigured(),
                "availableProviders", providers.keySet().stream().sorted().toList()
        );
    }
}
