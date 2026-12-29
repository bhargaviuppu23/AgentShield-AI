package com.agentshield.service;

import com.agentshield.enums.Decision;
import com.agentshield.enums.RiskLevel;
import com.agentshield.model.InvestigationEvent;
import com.agentshield.repository.InvestigationEventRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

@Service
public class InvestigationService {

    private final InvestigationEventRepository eventRepo;

    public InvestigationService(InvestigationEventRepository eventRepo) {
        this.eventRepo = eventRepo;
    }

    public InvestigationEvent record(
            String traceId,
            String sessionId,
            String interactionId,
            String toolCallId,
            String agentId,
            String agentName,
            String stage,
            int sequence,
            String title,
            String detail,
            RiskLevel severity,
            Decision decision,
            String threatCategory,
            Map<String, Object> metadata
    ) {
        InvestigationEvent event = new InvestigationEvent();
        event.setTraceId(traceId);
        event.setSessionId(sessionId);
        event.setInteractionId(interactionId);
        event.setToolCallId(toolCallId);
        event.setAgentId(agentId);
        event.setAgentName(agentName);
        event.setStage(stage);
        event.setSequence(sequence);
        event.setTitle(title);
        event.setDetail(detail);
        event.setSeverity(severity != null ? severity : RiskLevel.LOW);
        event.setDecision(decision);
        event.setThreatCategory(threatCategory);
        if (metadata != null) event.setMetadata(metadata);
        event.setTimestamp(Instant.now());
        return eventRepo.save(event);
    }

    public List<InvestigationEvent> getTimeline(String traceId) {
        return eventRepo.findByTraceIdOrderBySequenceAscTimestampAsc(traceId);
    }

    public List<Map<String, Object>> listTraces(
            String agentId,
            RiskLevel severity,
            String threatCategory,
            Decision decision,
            String search
    ) {
        String q = search == null ? "" : search.trim().toLowerCase(Locale.ROOT);
        Map<String, List<InvestigationEvent>> grouped = eventRepo.findAllByOrderByTimestampDesc().stream()
                .filter(e -> e.getTraceId() != null)
                .collect(Collectors.groupingBy(InvestigationEvent::getTraceId, LinkedHashMap::new, Collectors.toList()));

        List<Map<String, Object>> traces = new ArrayList<>();
        for (Map.Entry<String, List<InvestigationEvent>> entry : grouped.entrySet()) {
            List<InvestigationEvent> events = entry.getValue().stream()
                    .sorted(Comparator.comparingInt(InvestigationEvent::getSequence)
                            .thenComparing(InvestigationEvent::getTimestamp))
                    .toList();
            if (events.isEmpty()) continue;

            InvestigationEvent first = events.get(0);
            InvestigationEvent last = events.get(events.size() - 1);
            RiskLevel maxSev = events.stream()
                    .map(InvestigationEvent::getSeverity)
                    .max(Comparator.comparingInt(this::sevRank))
                    .orElse(RiskLevel.LOW);
            Decision finalDecision = events.stream()
                    .map(InvestigationEvent::getDecision)
                    .filter(d -> d != null)
                    .reduce((a, b) -> b)
                    .orElse(null);

            if (agentId != null && !agentId.isBlank() && !agentId.equals(first.getAgentId())) continue;
            if (severity != null && maxSev != severity) continue;
            if (decision != null && finalDecision != decision) continue;
            if (threatCategory != null && !threatCategory.isBlank()
                    && events.stream().noneMatch(e -> threatCategory.equalsIgnoreCase(e.getThreatCategory()))) continue;
            if (!q.isEmpty() && events.stream().noneMatch(e ->
                    contains(e.getTitle(), q) || contains(e.getDetail(), q) || contains(e.getAgentName(), q) || contains(e.getTraceId(), q))) continue;

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("traceId", entry.getKey());
            row.put("agentId", first.getAgentId());
            row.put("agentName", first.getAgentName());
            row.put("eventCount", events.size());
            row.put("maxSeverity", maxSev.name());
            row.put("decision", finalDecision != null ? finalDecision.name() : "INFO");
            row.put("startedAt", first.getTimestamp());
            row.put("endedAt", last.getTimestamp());
            row.put("summary", first.getTitle());
            row.put("events", events);
            traces.add(row);
        }
        return traces;
    }

    private int sevRank(RiskLevel r) {
        if (r == null) return 0;
        return switch (r) {
            case CRITICAL -> 4;
            case HIGH -> 3;
            case MEDIUM -> 2;
            case LOW -> 1;
        };
    }

    private boolean contains(String v, String q) {
        return v != null && v.toLowerCase(Locale.ROOT).contains(q);
    }
}
