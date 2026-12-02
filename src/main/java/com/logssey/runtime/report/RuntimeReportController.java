package com.logssey.runtime.report;

import java.security.Principal;

import com.logssey.runtime.report.dto.RuntimeReportListResponse;
import com.logssey.runtime.report.dto.RuntimeReportResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/runtime")
public class RuntimeReportController {

    private final RuntimeReportService service;

    public RuntimeReportController(RuntimeReportService service) {
        this.service = service;
    }

    @PostMapping("/findings/{findingId}/reports")
    public ResponseEntity<RuntimeReportResponse> request(@PathVariable long findingId, Principal principal) {
        return ResponseEntity.accepted().body(service.request(
                findingId, principal == null ? null : principal.getName()));
    }

    @GetMapping("/findings/{findingId}/reports")
    public RuntimeReportListResponse reports(@PathVariable long findingId, Principal principal) {
        return service.reports(findingId, principal == null ? null : principal.getName());
    }

    @GetMapping("/reports/{reportId}")
    public RuntimeReportResponse report(@PathVariable long reportId, Principal principal) {
        return service.report(reportId, principal == null ? null : principal.getName());
    }
}
