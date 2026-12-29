package com.agentshield.controller;

import com.agentshield.dto.ReportGenerateRequest;
import com.agentshield.model.AssessmentReport;
import com.agentshield.service.ReportService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/reports")
@PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
@Tag(name = "Assessment Reports", description = "Security assessment report generation and export")
public class ReportController {

    private final ReportService reportService;

    public ReportController(ReportService reportService) {
        this.reportService = reportService;
    }

    @GetMapping
    @Operation(summary = "List generated assessment reports")
    public ResponseEntity<List<AssessmentReport>> list() {
        return ResponseEntity.ok(reportService.findAll());
    }

    @PostMapping("/generate")
    @Operation(summary = "Generate a new assessment report from real MongoDB interaction records")
    public ResponseEntity<AssessmentReport> generate(
            @RequestBody(required = false) ReportGenerateRequest request,
            Authentication auth
    ) {
        return ResponseEntity.status(HttpStatus.CREATED).body(reportService.generate(request, auth.getName()));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get assessment report details")
    public ResponseEntity<AssessmentReport> getById(@PathVariable String id) {
        return ResponseEntity.ok(reportService.findById(id));
    }

    @GetMapping("/{id}/export/csv")
    @Operation(summary = "Download assessment report as CSV")
    public ResponseEntity<byte[]> exportCsv(@PathVariable String id) {
        String csv = reportService.exportCsv(id);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"agentshield-report-" + id + ".csv\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv.getBytes(StandardCharsets.UTF_8));
    }
}
