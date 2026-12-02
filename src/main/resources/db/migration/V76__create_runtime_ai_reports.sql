-- Evidence-grounded runtime investigation reports. Generation is asynchronous so model latency
-- never blocks event ingestion or finding creation.

-- The AI dispatch ledger was introduced by the Secret feature as a shared provider budget.
-- Runtime reports participate in the same cross-replica and cross-feature limit.
ALTER TABLE secret_ai_call_ledger
    ALTER COLUMN purpose TYPE VARCHAR(24);
ALTER TABLE secret_ai_call_ledger
    DROP CONSTRAINT secret_ai_call_ledger_purpose_check;
ALTER TABLE secret_ai_call_ledger
    ADD CONSTRAINT secret_ai_call_ledger_purpose_check
        CHECK (purpose IN ('GUIDE', 'BRIEFING', 'RUNTIME_REPORT'));

CREATE TABLE runtime_ai_reports (
    report_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES runtime_findings (finding_id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED')),
    source_hash VARCHAR(64) NOT NULL CHECK (source_hash ~ '^[0-9a-f]{64}$'),
    source_snapshot JSONB NOT NULL,
    prompt_version VARCHAR(80) NOT NULL,
    provider VARCHAR(40) NOT NULL,
    model_id VARCHAR(160),
    output_json JSONB,
    rendered_markdown TEXT,
    edited_markdown TEXT,
    requested_by_user_id BIGINT REFERENCES dashboard_users (user_id) ON DELETE SET NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    input_tokens INTEGER CHECK (input_tokens IS NULL OR input_tokens >= 0),
    output_tokens INTEGER CHECK (output_tokens IS NULL OR output_tokens >= 0),
    latency_ms BIGINT CHECK (latency_ms IS NULL OR latency_ms >= 0),
    error_code VARCHAR(80),
    error_message VARCHAR(500),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    CONSTRAINT ck_runtime_ai_report_result CHECK (
        (status = 'SUCCEEDED' AND output_json IS NOT NULL AND rendered_markdown IS NOT NULL
            AND completed_at IS NOT NULL AND error_code IS NULL)
        OR (status = 'FAILED' AND completed_at IS NOT NULL AND error_code IS NOT NULL)
        OR (status IN ('QUEUED', 'RUNNING') AND output_json IS NULL AND completed_at IS NULL)
    )
);

CREATE INDEX idx_runtime_ai_reports_finding
    ON runtime_ai_reports (finding_id, requested_at DESC, report_id DESC);
CREATE INDEX idx_runtime_ai_reports_queue
    ON runtime_ai_reports (requested_at, report_id)
    WHERE status = 'QUEUED';
CREATE UNIQUE INDEX uq_runtime_ai_reports_active_snapshot
    ON runtime_ai_reports (finding_id, source_hash, prompt_version)
    WHERE status IN ('QUEUED', 'RUNNING', 'SUCCEEDED');

CREATE TABLE runtime_ai_report_evidence (
    report_id BIGINT NOT NULL REFERENCES runtime_ai_reports (report_id) ON DELETE CASCADE,
    evidence_id VARCHAR(20) NOT NULL CHECK (evidence_id ~ '^E-[0-9]{3,}$'),
    runtime_event_id BIGINT NOT NULL REFERENCES runtime_events (runtime_event_id) ON DELETE RESTRICT,
    PRIMARY KEY (report_id, evidence_id),
    CONSTRAINT uq_runtime_ai_report_event UNIQUE (report_id, runtime_event_id)
);

CREATE TABLE runtime_ai_report_events (
    report_event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    report_id BIGINT NOT NULL REFERENCES runtime_ai_reports (report_id) ON DELETE CASCADE,
    event_type VARCHAR(30) NOT NULL
        CHECK (event_type IN ('REQUESTED', 'STARTED', 'REQUEUED', 'SUCCEEDED', 'FAILED', 'EXHAUSTED')),
    actor_user_id BIGINT REFERENCES dashboard_users (user_id) ON DELETE SET NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_runtime_ai_report_events_report
    ON runtime_ai_report_events (report_id, occurred_at, report_event_id);
