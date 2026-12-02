package com.logssey.runtime.report;

import java.time.Duration;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import com.logssey.report.ReportClaudeKeySource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reads the runtime-report Claude key with the dashboard workload identity.
 * Successful reads are cached for rotation-friendly reuse; failures are cached briefly so a broken
 * IAM policy or unavailable Secrets Manager endpoint cannot create a retry storm.
 */
final class RuntimeClaudeKeyStore implements Supplier<String> {

    private static final Logger log = LoggerFactory.getLogger(RuntimeClaudeKeyStore.class);
    static final String TEAM_KEY_SECRET_ID = "logssey/dashboard/ai/claude-api-key";
    static final Duration KEEP_KEY = Duration.ofMinutes(10);
    static final Duration KEEP_FAILURE = Duration.ofMinutes(1);
    private static final String SECRET_ID = "[A-Za-z0-9/_+=.@:-]{1,512}";
    private static final String REGION = "[a-z]{2}(?:-[a-z]+)+-[0-9]+";

    private final Supplier<String> reader;
    private final LongSupplier clock;
    private String key;
    private long readAt;
    private boolean failed;

    RuntimeClaudeKeyStore(Supplier<String> reader, LongSupplier clock) {
        this.reader = reader;
        this.clock = clock;
    }

    static RuntimeClaudeKeyStore secretsManager(
            String secretId, String region, String mode, String profile, String credentialsFile) {
        String resolvedSecretId = secretId == null || secretId.isBlank()
                ? TEAM_KEY_SECRET_ID : secretId.strip();
        if (!resolvedSecretId.matches(SECRET_ID)
                || region == null || !region.matches(REGION)) {
            return null;
        }
        return new RuntimeClaudeKeyStore(
                () -> ReportClaudeKeySource.read(
                        resolvedSecretId, region, mode, profile, credentialsFile),
                System::nanoTime);
    }

    /** Returns a printable-ASCII key or null. The key and AWS exception message are never logged. */
    @Override
    public synchronized String get() {
        long now = clock.getAsLong();
        long keep = failed ? KEEP_FAILURE.toNanos() : KEEP_KEY.toNanos();
        if (readAt != 0 && now - readAt < keep) {
            return failed ? null : key;
        }
        String value;
        String failureType = null;
        try {
            value = reader.get();
        } catch (RuntimeException unavailable) {
            value = null;
            failureType = unavailable.getClass().getSimpleName();
        }
        boolean usable = value != null && !value.isBlank() && value.length() <= 4_096
                && value.strip().chars().allMatch(character -> character >= 0x21 && character <= 0x7e);
        key = usable ? value.strip() : null;
        if (!usable && !failed) {
            log.warn("Runtime Claude key unavailable from Secrets Manager: {}",
                    failureType == null ? "EMPTY_OR_INVALID" : failureType);
        } else if (usable && failed) {
            log.info("Runtime Claude key available from Secrets Manager again");
        }
        failed = !usable;
        readAt = now == 0 ? 1 : now;
        return key;
    }
}
