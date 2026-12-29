package com.agentshield.service;

import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class SecurityEventBroadcaster {

    private record Subscriber(SseEmitter emitter, String userEmail, String role) {}

    private final List<Subscriber> subscribers = new CopyOnWriteArrayList<>();

    public SseEmitter subscribe() {
        return subscribe("system", "ADMIN");
    }

    public SseEmitter subscribe(String userEmail, String role) {
        SseEmitter emitter = new SseEmitter(180_000L); // 3 min; client requests new single-use ticket on reconnect
        Subscriber sub = new Subscriber(emitter, userEmail, role);
        subscribers.add(sub);
        emitter.onCompletion(() -> subscribers.remove(sub));
        emitter.onTimeout(() -> subscribers.remove(sub));
        emitter.onError(e -> subscribers.remove(sub));
        try {
            emitter.send(SseEmitter.event()
                    .name("connected")
                    .data(Map.of(
                            "message", "Connected to AgentShield authenticated event stream",
                            "role", role,
                            "timestamp", Instant.now().toString()
                    )));
        } catch (IOException e) {
            subscribers.remove(sub);
        }
        return emitter;
    }

    public void broadcast(String eventType, Map<String, Object> payload) {
        if (subscribers.isEmpty()) return;
        for (Subscriber sub : subscribers) {
            if (!isAuthorizedForEvent(sub, eventType, payload)) {
                continue;
            }
            try {
                sub.emitter().send(SseEmitter.event()
                        .name(eventType)
                        .data(payload));
            } catch (Exception ex) {
                subscribers.remove(sub);
            }
        }
    }

    private boolean isAuthorizedForEvent(Subscriber sub, String eventType, Map<String, Object> payload) {
        if ("ADMIN".equalsIgnoreCase(sub.role())) {
            return true;
        }
        if ("SECURITY_ANALYST".equalsIgnoreCase(sub.role())) {
            // Approval events are restricted to ADMIN or the requester who initiated them
            if ("approval_pending".equals(eventType) || "approval_resolved".equals(eventType)) {
                Object requester = payload.get("requestedByUser");
                return requester != null && String.valueOf(requester).equalsIgnoreCase(sub.userEmail());
            }
            // Analysts may subscribe to security monitoring events
            return "tool_call".equals(eventType)
                    || "security_alert".equals(eventType)
                    || "behaviour_anomaly".equals(eventType)
                    || "document_flagged".equals(eventType)
                    || "attack_chain_incident".equals(eventType);
        }
        return false;
    }
}
