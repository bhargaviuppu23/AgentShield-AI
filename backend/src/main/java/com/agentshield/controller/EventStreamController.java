package com.agentshield.controller;

import com.agentshield.service.SecurityEventBroadcaster;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/events")
@Tag(name = "Real-Time Event Stream", description = "Server-Sent Events feed for live gateway, alert, approval, and anomaly events")
public class EventStreamController {

    private final SecurityEventBroadcaster broadcaster;

    public EventStreamController(SecurityEventBroadcaster broadcaster) {
        this.broadcaster = broadcaster;
    }

    @GetMapping(value = "/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    @Operation(summary = "Subscribe to real-time SSE security event stream")
    public SseEmitter stream() {
        return broadcaster.subscribe();
    }
}
