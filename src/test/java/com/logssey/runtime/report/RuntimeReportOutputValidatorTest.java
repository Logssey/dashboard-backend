package com.logssey.runtime.report;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

class RuntimeReportOutputValidatorTest {

    private final RuntimeReportOutputValidator validator = new RuntimeReportOutputValidator();

    @Test
    void rejectsReferencesThatAreNotInTheSnapshot() {
        var snapshot = snapshot();
        var output = new RuntimeReportOutput(
                "요약", "Finding 요약",
                List.of(new RuntimeReportOutput.TimelineItem(
                        "2026-01-01T00:00:00Z", "타임라인", List.of("E-001"))),
                List.of(new RuntimeReportOutput.Observation("관찰", List.of("E-999"))),
                List.of(), List.of(), List.of());

        assertThatThrownBy(() -> validator.validate(snapshot, output))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("unknown evidence");
    }

    @Test
    void rejectsTimelineTimestampsThatAreNotInTheSnapshot() {
        var output = new RuntimeReportOutput(
                "요약", "Finding 요약",
                List.of(new RuntimeReportOutput.TimelineItem(
                        "2026-01-02T00:00:00Z", "타임라인", List.of("E-001"))),
                List.of(new RuntimeReportOutput.Observation("관찰", List.of("E-001"))),
                List.of(), List.of(), List.of());

        assertThatThrownBy(() -> validator.validate(snapshot(), output))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("timestamp");
    }

    @Test
    void rejectsUnsupportedHypothesisConfidence() {
        var output = new RuntimeReportOutput(
                "요약", "Finding 요약",
                List.of(new RuntimeReportOutput.TimelineItem(
                        "2026-01-01T00:00:00Z", "타임라인", List.of("E-001"))),
                List.of(new RuntimeReportOutput.Observation("관찰", List.of("E-001"))),
                List.of(new RuntimeReportOutput.Hypothesis(
                        "가설", "CERTAIN", "설명", List.of("E-001"), List.of())),
                List.of(), List.of());

        assertThatThrownBy(() -> validator.validate(snapshot(), output))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("confidence");
    }

    private static RuntimeReportEvidenceSnapshot snapshot() {
        var process = new RuntimeReportEvidenceSnapshot.Process(1L, null, "/bin/sh", List.of(), null, "1000");
        var target = new RuntimeReportEvidenceSnapshot.Target("PROCESS", "/bin/sh", "EXEC");
        var finding = new RuntimeReportEvidenceSnapshot.Finding(
                1, "RTF-000001", new RuntimeReportEvidenceSnapshot.Rule("RUN-001", "셸 실행", "1.0.0"),
                "UNREVIEWED", "OPEN", "UNDECIDED", "WARNING", "PENDING_CONTEXT", null,
                "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", 1, List.of("FALCO"),
                null, process, target, null, null, null, 1);
        var evidence = new RuntimeReportEvidenceSnapshot.Evidence(
                "E-001", 1, "FALCO", "source-1", "PROCESS_EXEC", "RUN-001", "1.0.0",
                "WARNING", "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", process, target,
                "COMPLETE", List.of(), "RESOLVED", "GROUPED", null);
        return new RuntimeReportEvidenceSnapshot("runtime-report-evidence-v1", finding, 1, false, List.of(evidence));
    }
}
