package com.logssey.runtime.report;

import java.util.List;

import com.logssey.runtime.ingest.RuntimePayloadMasker;
import org.springframework.stereotype.Component;

@Component
public class RuntimeReportRedactor {

    private final RuntimePayloadMasker masker;

    public RuntimeReportRedactor(RuntimePayloadMasker masker) {
        this.masker = masker;
    }

    public String text(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        String safe = masker.maskText(value).replace("\0", "");
        return safe.length() <= maxLength ? safe : safe.substring(0, maxLength) + "…";
    }

    public List<String> arguments(List<String> values) {
        if (values == null) {
            return List.of();
        }
        return values.stream().limit(16).map(value -> text(value, 500)).toList();
    }
}
