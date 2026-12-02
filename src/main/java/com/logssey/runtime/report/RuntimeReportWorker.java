package com.logssey.runtime.report;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Value;

@Component
public class RuntimeReportWorker {

    private final RuntimeReportService service;
    private final long runningTimeoutSeconds;
    private final int maxAttempts;

    public RuntimeReportWorker(
            RuntimeReportService service,
            @Value("${logssey.runtime.report.worker-running-timeout-seconds:180}") long runningTimeoutSeconds,
            @Value("${logssey.runtime.report.worker-max-attempts:3}") int maxAttempts) {
        this.service = service;
        this.runningTimeoutSeconds = runningTimeoutSeconds;
        this.maxAttempts = maxAttempts;
    }

    @Scheduled(fixedDelayString = "${logssey.runtime.report.worker-delay-ms:5000}")
    public void processQueuedReport() {
        service.recoverStale(runningTimeoutSeconds, maxAttempts);
        service.processNext();
    }
}
