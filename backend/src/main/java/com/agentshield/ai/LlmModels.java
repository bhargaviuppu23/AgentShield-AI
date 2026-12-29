package com.agentshield.ai;

import java.util.List;
import java.util.Map;

public final class LlmModels {

    private LlmModels() {}

    public record ToolDeclaration(
            String name,
            String description,
            Map<String, Object> parametersSchema
    ) {}

    public record ProposedToolCall(
            String name,
            Map<String, Object> arguments,
            String thoughtSignature
    ) {
        public ProposedToolCall(String name, Map<String, Object> arguments) {
            this(name, arguments, null);
        }
    }

    public record FunctionResponsePart(
            String name,
            Map<String, Object> payload
    ) {}

    public record ChatMessage(
            String role, // "user" | "model" | "function"
            String text,
            List<ProposedToolCall> toolCalls,
            String functionResponseName,
            Map<String, Object> functionResponsePayload,
            List<FunctionResponsePart> functionResponses
    ) {
        public ChatMessage(
                String role,
                String text,
                List<ProposedToolCall> toolCalls,
                String functionResponseName,
                Map<String, Object> functionResponsePayload
        ) {
            this(role, text, toolCalls, functionResponseName, functionResponsePayload, List.of());
        }

        public static ChatMessage userText(String text) {
            return new ChatMessage("user", text, List.of(), null, null, List.of());
        }

        public static ChatMessage modelTurn(String text, List<ProposedToolCall> toolCalls) {
            return new ChatMessage("model", text, toolCalls != null ? toolCalls : List.of(), null, null, List.of());
        }

        public static ChatMessage functionResponse(String toolName, Map<String, Object> payload) {
            return new ChatMessage("function", null, List.of(), toolName, payload,
                    List.of(new FunctionResponsePart(toolName, payload)));
        }

        public static ChatMessage functionResponses(List<FunctionResponsePart> responses) {
            return new ChatMessage("function", null, List.of(), null, null,
                    responses != null ? responses : List.of());
        }
    }

    public record LlmResponse(
            String provider,
            String model,
            String text,
            List<ProposedToolCall> proposedToolCalls,
            String finishReason
    ) {}

    public record ThreatClassification(
            boolean available,
            boolean suspicious,
            String primaryCategory,
            String severity,
            double confidence,
            String explanation
    ) {
        public static ThreatClassification unavailable(String reason) {
            return new ThreatClassification(false, false, "NONE", "LOW", 0.0, reason);
        }
    }
}
