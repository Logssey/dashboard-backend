package com.logssey.runtime.report;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class RuntimeClaudeKeyStoreTest {

    @Test
    void cachesAUsableKeyAndRefreshesAfterTheSuccessTtl() {
        var reads = new AtomicInteger();
        var clock = new AtomicLong(1);
        var store = new RuntimeClaudeKeyStore(
                () -> "sk-ant-runtime-" + reads.incrementAndGet(), clock::get);

        assertThat(store.get()).isEqualTo("sk-ant-runtime-1");
        assertThat(store.get()).isEqualTo("sk-ant-runtime-1");
        assertThat(reads).hasValue(1);

        clock.addAndGet(RuntimeClaudeKeyStore.KEEP_KEY.toNanos() + 1);

        assertThat(store.get()).isEqualTo("sk-ant-runtime-2");
        assertThat(reads).hasValue(2);
    }

    @Test
    void brieflyCachesFailuresAndRecoversWithoutExposingTheFailure() {
        var reads = new AtomicInteger();
        var clock = new AtomicLong(1);
        var store = new RuntimeClaudeKeyStore(() -> {
            if (reads.incrementAndGet() == 1) {
                throw new IllegalStateException("message-containing-secret-material");
            }
            return "sk-ant-recovered";
        }, clock::get);

        assertThat(store.get()).isNull();
        assertThat(store.get()).isNull();
        assertThat(reads).hasValue(1);

        clock.addAndGet(RuntimeClaudeKeyStore.KEEP_FAILURE.toNanos() + 1);

        assertThat(store.get()).isEqualTo("sk-ant-recovered");
        assertThat(reads).hasValue(2);
    }

    @Test
    void rejectsInvalidSecretConfigurationWithoutCallingAws() {
        assertThat(RuntimeClaudeKeyStore.secretsManager(
                "bad secret id", "ap-northeast-1", "WORKLOAD", "", "")).isNull();
        assertThat(RuntimeClaudeKeyStore.secretsManager(
                "logssey/dashboard/ai/claude-api-key", "not-a-region", "WORKLOAD", "", "")).isNull();
    }

    @Test
    void aBlankSecretNameFallsBackToTheTeamSecret() {
        assertThat(RuntimeClaudeKeyStore.secretsManager(
                "", "ap-northeast-1", "WORKLOAD", "", "")).isNotNull();
    }
}
