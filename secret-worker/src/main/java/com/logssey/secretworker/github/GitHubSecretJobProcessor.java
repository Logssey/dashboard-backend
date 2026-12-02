package com.logssey.secretworker.github;

import static com.logssey.secret.run.progress.core.ScanExecutionObserver.*;

import com.logssey.secretworker.ClaimedSecretJob;
import com.logssey.secretworker.SecretJobExecutionService;
import com.logssey.secretworker.SecretJobFailure;
import com.logssey.secretworker.SecretJobFailureCode;
import com.logssey.secretworker.SecretJobProcessor;
import com.logssey.secretworker.SecretJobProperties;
import com.logssey.secretworker.detection.SecretFindingNormalizer;
import com.logssey.secretworker.detection.SecretFindingRepository;
import com.logssey.secretworker.detector.DetectionFailure;
import com.logssey.secretworker.detector.SecretContentDetector;
import com.logssey.secretworker.validation.AwsValidationResult;
import com.logssey.secretworker.validation.AwsValidationService;
import com.logssey.secretworker.validation.CredentialValidationResult;
import com.logssey.secretworker.validation.GitHubPatValidator;
import com.logssey.secretworker.validation.SecretValidationAttemptRepository;

import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/** Processes only approved GitHub scopes; bytes remain in the collector's synchronous callback. */
public final class GitHubSecretJobProcessor implements SecretJobProcessor {
    private final JdbcTemplate jdbc;
    private final GitHubCollector collector;
    private final java.util.function.BiFunction<Long, Long, GitHubCollector> connectionCollectors;
    private final SecretContentDetector detector;
    private final SecretFindingRepository findings;
    private final SecretFindingNormalizer normalizer;
    private final AwsValidationService validator;
    private final SecretValidationAttemptRepository attempts;
    private final SecretJobProperties jobs;
    private final GitHubPatValidator githubValidator;
    private final com.logssey.secretworker.validation.NotionTokenValidator notionValidator;
    private final List<GitHubRepositoryAccessSink> accessSinks;
    private com.logssey.secretworker.access.AnonymousAccessProbe accessProbe =
            com.logssey.secretworker.access.AnonymousAccessProbe.disabled();

    /** Opens each scanned repository from outside before recording its exposure range. */
    GitHubSecretJobProcessor withAccessProbe(com.logssey.secretworker.access.AnonymousAccessProbe probe) {
        this.accessProbe = java.util.Objects.requireNonNull(probe);
        return this;
    }

    GitHubSecretJobProcessor(JdbcTemplate jdbc, GitHubCollector collector,
                             SecretContentDetector detector, SecretFindingRepository findings,
                             SecretFindingNormalizer normalizer, AwsValidationService validator,
                             SecretValidationAttemptRepository attempts, SecretJobProperties jobs) {
        this(
                jdbc,
                collector,
                detector,
                findings,
                normalizer,
                validator,
                attempts,
                jobs,
                new GitHubPatValidator(false),
                List.of());
    }

    GitHubSecretJobProcessor(
            JdbcTemplate jdbc,
            GitHubCollector collector,
            SecretContentDetector detector,
            SecretFindingRepository findings,
            SecretFindingNormalizer normalizer,
            AwsValidationService validator,
            SecretValidationAttemptRepository attempts,
            SecretJobProperties jobs,
            GitHubPatValidator githubValidator,
            List<GitHubRepositoryAccessSink> accessSinks) {
        this(jdbc, collector, detector, findings, normalizer, validator, attempts, jobs,
                githubValidator, accessSinks,
                new com.logssey.secretworker.validation.NotionTokenValidator(false));
    }

    GitHubSecretJobProcessor(
            JdbcTemplate jdbc,
            GitHubCollector collector,
            SecretContentDetector detector,
            SecretFindingRepository findings,
            SecretFindingNormalizer normalizer,
            AwsValidationService validator,
            SecretValidationAttemptRepository attempts,
            SecretJobProperties jobs,
            GitHubPatValidator githubValidator,
            List<GitHubRepositoryAccessSink> accessSinks,
            com.logssey.secretworker.validation.NotionTokenValidator notionValidator) {
        this(jdbc, collector, detector, findings, normalizer, validator, attempts, jobs,
                githubValidator, accessSinks, notionValidator, null);
    }

    GitHubSecretJobProcessor(JdbcTemplate jdbc, GitHubCollector collector,
            SecretContentDetector detector, SecretFindingRepository findings,
            SecretFindingNormalizer normalizer, AwsValidationService validator,
            SecretValidationAttemptRepository attempts, SecretJobProperties jobs,
            GitHubPatValidator githubValidator, List<GitHubRepositoryAccessSink> accessSinks,
            com.logssey.secretworker.validation.NotionTokenValidator notionValidator,
            java.util.function.BiFunction<Long, Long, GitHubCollector> connectionCollectors) {
        this.githubValidator = githubValidator;
        this.notionValidator = notionValidator;
        this.accessSinks = List.copyOf(accessSinks);
        this.jdbc = jdbc;
        this.collector = collector;
        this.connectionCollectors = connectionCollectors;
        this.detector = detector;
        this.findings = findings;
        this.normalizer = normalizer;
        this.validator = validator;
        this.attempts = attempts;
        this.jobs = jobs;
    }

    @Override
    public String provider() {
        return "GITHUB";
    }

    @Override
    public void process(ClaimedSecretJob job, SecretJobExecutionService execution) {
        if (attempts.isManual(job)) {
            new com.logssey.secretworker.validation.CredentialRevalidationProcessor(
                            jdbc, normalizer, detector, attempts, validator, githubValidator, notionValidator)
                    .process(
                            job,
                            execution,
                            (target, sink) -> {
                                var approved =
                                        GitHubApprovedScope.fromApprovedRef(
                                                (String) target.get("approved_ref"),
                                                (String) target.get("history_limit"));
                                String ref = (String) target.get("source_object_ref"),
                                        prefix =
                                                approved.owner()
                                                        + "/"
                                                        + approved.repository()
                                                        + "/";
                                if (!ref.startsWith(prefix)) return false;
                                return collectorFor(job)
                                                .collectFile(
                                                        approved,
                                                        ref.substring(prefix.length()),
                                                        GitHubCollectionLimits.DEFAULT,
                                                        (source, bytes) ->
                                                                sink.accept(
                                                                        ref,
                                                                        source.blobSha(),
                                                                        bytes))
                                                .status()
                                        == GitHubCollector.Status.SUCCEEDED;
                            });
            return;
        }
        var heartbeat = Executors.newSingleThreadScheduledExecutor(
                Thread.ofVirtual().name("secret-job-lease-heartbeat").factory());
        var leaseLost = new AtomicBoolean();
        long intervalMillis = Math.max(1_000L, jobs.leaseDuration().toMillis() / 3);
        var task = heartbeat.scheduleWithFixedDelay(() -> {
            try {
                if (!execution.renewLease(job.jobId(), job.leaseToken())) leaseLost.set(true);
            } catch (RuntimeException error) {
                leaseLost.set(true);
            }
        }, intervalMillis, intervalMillis, TimeUnit.MILLISECONDS);
        try {
            processScopes(job, execution, leaseLost);
        } finally {
            task.cancel(true);
            heartbeat.shutdownNow();
        }
    }

    private void processScopes(ClaimedSecretJob job, SecretJobExecutionService execution,
                               AtomicBoolean leaseLost) {
        List<Scope> scopes =
                jdbc.query(
                        """
SELECT rs.run_scope_id, s.approved_ref, s.history_limit, s.enabled,
       c.scope_version, r.scope_version AS run_scope_version, c.status, s.revision, rs.scope_revision AS captured_revision
FROM secret_scan_runs r
JOIN secret_connections c ON c.connection_id = r.connection_id
JOIN secret_run_scopes rs ON rs.run_id = r.run_id
JOIN secret_connection_scopes s ON s.scope_id = rs.scope_id
    AND s.connection_id = c.connection_id
WHERE r.run_id = ? AND r.job_id = ? AND r.connection_id = ? AND c.provider = 'GITHUB'
ORDER BY rs.run_scope_id
""",
                        (rs, row) ->
                                new Scope(
                                        rs.getLong("run_scope_id"),
                                        rs.getString("approved_ref"),
                                        rs.getString("history_limit"),
                                        rs.getBoolean("enabled"),
                                        rs.getLong("scope_version"),
                                        rs.getLong("run_scope_version"),
                                        rs.getString("status"),
                                        rs.getLong("revision"),
                                        rs.getObject("captured_revision", Long.class)),
                        job.runId(),
                        job.jobId(),
                        job.connectionId());
        if (scopes.isEmpty() || scopes.stream().anyMatch(scope -> !scope.enabled()
                || !"ACTIVE".equals(scope.connectionStatus())
                || scope.connectionVersion() != scope.runVersion() || !java.util.Objects.equals(scope.capturedRevision(),scope.revision()))) {
            throw new SecretJobFailure(SecretJobFailureCode.SOURCE_ACCESS_DENIED, false);
        }
        withLease(
                job,
                execution,
                () ->
                        jdbc.update(
                                """
                                UPDATE secret_scan_runs SET collection_status = 'RUNNING',
                                    detection_status = 'RUNNING', validation_status = 'RUNNING'
                                WHERE run_id = ?
                                """,
                                job.runId()));

        ValidationProgress validation = new ValidationProgress();
        int successfulScopes = 0;
        int acceptedObjects = 0;
        int totalGaps = 0;
        String firstFailure = null;
        for (Scope scope : scopes) {
            if (leaseLost.get()) throw new SecretJobFailure(SecretJobFailureCode.LEASE_EXPIRED, true);
            int failuresBefore = validation.failed;
            ScopeResult result = processScope(job, scope, execution, validation);
            if (!execution.recordScopeEvidence(job.jobId(), job.leaseToken(), scope.id(), validation.failed > failuresBefore)) {
                throw new SecretJobFailure(SecretJobFailureCode.LEASE_EXPIRED, true);
            }
            if (result.usable()) successfulScopes++;
            acceptedObjects += result.objectCount();
            totalGaps += result.gapCount();
            if (firstFailure == null) firstFailure = result.failureCode();
        }
        boolean allSucceeded = successfulScopes == scopes.size() && totalGaps == 0;
        String collectionStatus =
                successfulScopes == 0 ? "FAILED" : allSucceeded ? "SUCCEEDED" : "PARTIAL";
        String detectionStatus = acceptedObjects == 0 ? allSucceeded ? "SKIPPED" : "FAILED"
                : totalGaps == 0 ? "SUCCEEDED" : "PARTIAL";
        String validationStatus = validation.status();
        String failureCode = !allSucceeded
                ? firstFailure == null ? "COLLECTION_PARTIAL" : firstFailure
                : "PARTIAL".equals(validationStatus) ? validation.failureCode() : null;
        withLease(
                job,
                execution,
                () ->
                        jdbc.update(
                                """
UPDATE secret_scan_runs SET collection_status = ?, detection_status = ?,
    validation_status = ?, failure_code = ?
WHERE run_id = ?
""",
                                collectionStatus,
                                detectionStatus,
                                validationStatus,
                                failureCode,
                                job.runId()));
        withLease(
                job,
                execution,
                () ->
                        jdbc.update(
                                """
UPDATE secret_case_revalidations SET runtime_fingerprint_version = ?
WHERE job_id = ?
""",
                                normalizer.keyVersion(),
                                job.jobId()));
        if (successfulScopes == 0) {
            throw new SecretJobFailure(retryCode(firstFailure), retryable(firstFailure));
        }
        if (attempts.hasRetryable(job))
            throw new SecretJobFailure(SecretJobFailureCode.VALIDATOR_TEMPORARY, true);
    }

    private ScopeResult processScope(ClaimedSecretJob job, Scope scope,
                                     SecretJobExecutionService execution, ValidationProgress validation) {
        GitHubApprovedScope approved;
        try {
            approved = GitHubApprovedScope.fromApprovedRef(scope.approvedRef(), scope.historyLimit());
        } catch (IllegalArgumentException error) {
            finishScope(job, scope.id(), "FAILED", 0, "INVALID_APPROVED_SCOPE", execution);
            return new ScopeResult(false, 0, 1, "INVALID_APPROVED_SCOPE");
        }
        withLease(
                job,
                execution,
                () ->
                        jdbc.update(
                                """
UPDATE secret_run_scopes SET collection_status = 'RUNNING', started_at = COALESCE(started_at, ?),
    finished_at = NULL, object_count = 0, failure_code = NULL, exclusion_reasons = NULL,
    source_commit_sha = NULL
WHERE run_scope_id = ?
""",
                                utcNow(),
                                scope.id()));
        AtomicLong toolRunId = new AtomicLong();
        withLease(job, execution, () -> toolRunId.set(findings.beginGitleaksRun(scope.id(),
                detector.engineVersion(), detector.configHash(), Instant.now())));
        AtomicReference<String> consumerFailure = new AtomicReference<>();
        GitHubCollector.Result result =
                collectorFor(job).observed(execution.observer(job, scope.id())).collect(
                        approved,
                        GitHubCollectionLimits.DEFAULT,
                        (source, bytes) -> {
                            if (!execution.renewLease(job.jobId(), job.leaseToken())) {
                                consumerFailure.set("LEASE_EXPIRED");
                                throw new SecretJobFailure(
                                        SecretJobFailureCode.LEASE_EXPIRED, true);
                            }
                            try {
                                var scan = execution.observer(job, scope.id()).measure(
                                    Stage.DETECTION, Operation.GITLEAKS_SCAN, () -> detector.scan(bytes));
                                String sourceRef =
                                        source.owner()
                                                + "/"
                                                + source.repository()
                                                + "/"
                                                + source.path();
                                var inspection =
                                        execution.observer(job, scope.id()).measure(
                                    Stage.DETECTION, Operation.CANDIDATE_NORMALIZATION, () -> normalizer.inspect(
                                                job.connectionId(),
                                                sourceRef,
                                                bytes,
                                                scan.findings(),scope.approvedRef()));
                                withLease(
                                        job,
                                        execution,
                                        () -> {
                                            findings.recordInspection(
                                                        toolRunId.get(),
                                                        sourceRef,
                                                        source.blobSha(),
                                                        inspection,
                                                        scan,
                                                        Instant.now(), execution.observer(job, scope.id()));
                                            // 발견 위치 링크를 검사 시점 파일에 고정하기 위해 읽은 커밋을 남긴다.
                                            jdbc.update("UPDATE secret_run_scopes SET object_count=COALESCE(object_count,0)+1,"
                                                            + "source_commit_sha=COALESCE(source_commit_sha,?) WHERE run_scope_id=?",
                                                    commitSha(source), scope.id());
                                        });
                                for (var candidate : inspection.awsCandidates()) {
                                    if (!validation.firstEncounter(
                                            candidate.credential(), scope.id())) continue;
                                    try {
                                        // Validation happens after the short persistence
                                        // transaction has returned.
                                        AwsValidationResult validationResult =
                                                attempts.validateAws(
                                                        job,
                                                        candidate.credential(),
                                                        candidate.material(),
                                                        false,
                                                        validator,
                                                        scope.id(),
                                                        sourceRef,
                                                        source.blobSha());
                                        validation.record(validationResult);
                                    } catch (SecretJobFailure error) {
                                        throw error;
                                    } catch (RuntimeException error) {
                                        // Provider and DB exception messages can contain credential
                                        // material.
                                        validation.failed();
                                    }
                                }
                                for (var candidate : inspection.githubCandidates()) {
                                    if (!validation.firstEncounter(
                                            candidate.credential(), scope.id())) continue;
                                    try {
                                        validation.record(
                                                attempts.validateGitHub(
                                                        job,
                                                        candidate,
                                                        githubValidator,
                                                        scope.id(),
                                                        sourceRef,
                                                        source.blobSha()));
                                    } catch (SecretJobFailure error) {
                                        throw error;
                                    } catch (RuntimeException ignored) {
                                        validation.failed();
                                    }
                                }
                                for (var candidate : inspection.notionCandidates()) {
                                    if (!validation.firstEncounter(candidate.credential(), scope.id()))
                                        continue;
                                    try {
                                        validation.record(attempts.validateNotion(
                                                job, candidate, notionValidator, scope.id(),
                                                sourceRef, source.blobSha()));
                                    } catch (SecretJobFailure error) {
                                        throw error;
                                    } catch (RuntimeException ignored) {
                                        validation.failed();
                                    }
                                }
                                for (var credential : inspection.credentials()) {
                                    if (Set.of("AWS", "GITHUB", "NOTION").contains(credential.issuer()))
                                        continue;
                                    if (!validation.firstEncounter(credential, scope.id()))
                                        continue;
                                    validation.record(
                                            attempts.recordUnsupported(
                                                    job, credential, scope.id()));
                                }
                            } catch (DetectionFailure error) {
                                consumerFailure.set("DETECTOR_" + error.code().name());
                                throw error;
                            } catch (RuntimeException error) {
                                consumerFailure.compareAndSet(null, "RESULT_PERSISTENCE_FAILED");
                                throw error;
                            }
                        });
        String status = result.status().name();
        String code =
                consumerFailure.get() != null
                        ? consumerFailure.get()
                        : result.gaps().isEmpty()
                                ? null
                                : "GITHUB_" + result.gaps().getFirst().code().name();
        withLease(job, execution, () -> findings.finishToolRun(toolRunId.get(), status, code, Instant.now()));
        GitHubCollector.RepositoryAccess access =
                !accessSinks.isEmpty()
                        ? collectorFor(job).observed(execution.observer(job, scope.id())).repositoryAccess(approved)
                        : null;
        // Open the repository from outside without any token. Public wins over every other
        // signal; a 404 to an anonymous caller means the repository is not open to the internet.
        // Changing exposure_range queues a new severity assessment, so the result is recorded.
        var probe =
                result.objectCount() > 0
                                && (result.status() == GitHubCollector.Status.SUCCEEDED
                                        || result.status() == GitHubCollector.Status.PARTIAL)
                        ? accessProbe.githubRepository(approved.owner(), approved.repository())
                        : com.logssey.secretworker.access.AnonymousAccessProbe.Result.DISABLED;
        String exposureRange =
                probe == com.logssey.secretworker.access.AnonymousAccessProbe.Result.DISABLED
                        ? null
                        : com.logssey.secretworker.access.AnonymousAccessProbe.range(
                                probe,
                                access != null && access.publicRepository() && access.metadataComplete(),
                                null);
        var exclusionCounts = new java.util.TreeMap<String, Long>();
        for (var gap : result.gaps()) {
            exclusionCounts.merge("GITHUB_" + gap.code().name(), 1L, Long::sum);
        }
        String exclusionJson = tools.jackson.databind.json.JsonMapper.builder().build()
                .writeValueAsString(exclusionCounts);
        withLease(
                job,
                execution,
                () -> {
                    jdbc.update(
                            "UPDATE secret_run_scopes SET"
                                + " collection_status=?,object_count=?,failure_code=?,finished_at=?,exclusion_reasons=?::jsonb"
                                + " WHERE run_scope_id=?",
                            status,
                            result.objectCount(),
                            code,
                            utcNow(),
                            exclusionJson,
                            scope.id());
                    if (access != null) {
                        List<Long> occurrenceIds =
                                jdbc.queryForList(
                                        "SELECT DISTINCT f.occurrence_id FROM secret_findings f"
                                            + " JOIN secret_tool_runs t USING(tool_run_id) WHERE"
                                            + " t.run_scope_id=? AND f.occurrence_id IS NOT NULL"
                                            + " ORDER BY f.occurrence_id",
                                        Long.class,
                                        scope.id());
                        var observation =
                                new GitHubRepositoryAccessObservation(
                                        scope.id(),
                                        occurrenceIds,
                                        access.publicRepository(),
                                        access.metadataComplete(),
                                        access.observedAt(),
                                        access.reasonCode());
                        for (var sink : accessSinks) sink.observe(observation);
                    }
                    if (exposureRange != null) {
                        jdbc.update(
                                "UPDATE secret_occurrences o SET exposure_range=? WHERE o.occurrence_id IN"
                                    + " (SELECT f.occurrence_id FROM secret_findings f JOIN secret_tool_runs t"
                                    + " USING(tool_run_id) WHERE t.run_scope_id=? AND f.occurrence_id IS NOT NULL)"
                                    + " AND o.exposure_range IS DISTINCT FROM ?",
                                exposureRange,
                                scope.id(),
                                exposureRange);
                    }
                });
        return new ScopeResult(result.status() == GitHubCollector.Status.SUCCEEDED
                || result.status() == GitHubCollector.Status.PARTIAL && result.objectCount() > 0,
                result.objectCount(), result.gaps().size(), code);
    }

    private void finishScope(ClaimedSecretJob job, long scopeId, String status, int objectCount,
                             String code, SecretJobExecutionService execution) {
        withLease(
                job,
                execution,
                () ->
                        jdbc.update(
                                """
UPDATE secret_run_scopes SET collection_status = ?, object_count = ?,
    failure_code = ?, finished_at = ?
WHERE run_scope_id = ?
""",
                                status,
                                objectCount,
                                code,
                                utcNow(),
                                scopeId));
    }

    private GitHubCollector collectorFor(ClaimedSecretJob job) {
        try {
            if (connectionCollectors == null) return collector;
            Long version = jdbc.queryForObject("SELECT scope_version FROM secret_scan_runs WHERE run_id=? AND job_id=?", Long.class, job.runId(), job.jobId());
            return connectionCollectors.apply(job.connectionId(), version);
        } catch (RuntimeException ignored) {
            throw new SecretJobFailure(SecretJobFailureCode.SOURCE_UNAVAILABLE, true);
        }
    }

    private void withLease(ClaimedSecretJob job, SecretJobExecutionService execution,
                                  Runnable persistence) {
        if (!execution.persistIfLeased(job.jobId(), job.leaseToken(), () -> {
            var current = jdbc.queryForList("""
                    SELECT c.connection_id FROM secret_connections c JOIN secret_scan_runs r USING(connection_id)
                    WHERE r.run_id=? AND r.job_id=? AND c.status='ACTIVE' AND c.scope_version=r.scope_version
                    """, job.runId(), job.jobId());
            if (current.isEmpty()) throw new SecretJobFailure(SecretJobFailureCode.SOURCE_ACCESS_DENIED, false);
            persistence.run();
        })) {
            throw new SecretJobFailure(SecretJobFailureCode.LEASE_EXPIRED, true);
        }
    }

    private static OffsetDateTime utcNow() {
        return Instant.now().atOffset(ZoneOffset.UTC);
    }

    /** Only a well-formed SHA-1/SHA-256 commit id is stored; anything else is dropped, never guessed. */
    static String commitSha(GitHubCollector.Source source) {
        String sha = source == null || source.commitSha() == null ? null
                : source.commitSha().toLowerCase(java.util.Locale.ROOT);
        return sha != null && sha.matches("[0-9a-f]{40}(?:[0-9a-f]{24})?") ? sha : null;
    }

    static final class ValidationProgress {
        private final Set<String> encountered = new HashSet<>();
        private int checked;
        private int inconclusive;
        private int failed;

        boolean firstEncounter(SecretFindingNormalizer.Credential credential, long runScopeId) {
            byte[] digest = "CONFIRMED".equals(credential.componentState())
                    ? credential.fingerprint() : credential.candidateLocator();
            String identity = runScopeId + ":" + credential.issuer() + ":" + credential.credentialType() + ":"
                    + credential.componentState() + ":" + credential.fingerprintKeyVersion() + ":"
                    + HexFormat.of().formatHex(digest);
            // Approval and exact synthetic evidence belong to one scope, even for the same key.
            return encountered.add(identity);
        }

        void record(AwsValidationResult result) {
            if (result.status() == AwsValidationResult.Status.UNCHECKED) {
                if (result.reason() != AwsValidationResult.Reason.DISABLED
                        && result.reason() != AwsValidationResult.Reason.SYNTHETIC_FIXTURE
                        && result.reason() != AwsValidationResult.Reason.SOURCE_GUARD_BLOCKED
                        && result.reason() != AwsValidationResult.Reason.VALIDATOR_NOT_ALLOWED)
                    inconclusive++;
            } else if (result.status() == AwsValidationResult.Status.UNKNOWN) {
                inconclusive++;
            } else {
                checked++;
            }
        }

        void record(CredentialValidationResult result) {
            if (Set.of("VALID", "INVALID").contains(result.result())) checked++;
            else if (!("UNCHECKED".equals(result.result())
                    && Set.of("DISABLED", "SYNTHETIC_FIXTURE", "SOURCE_GUARD_BLOCKED", "VALIDATOR_NOT_ALLOWED")
                            .contains(result.reasonCode()))) inconclusive++;
        }

        void failed() { failed++; }

        String status() {
            if (failed > 0 || inconclusive > 0) return "PARTIAL";
            return checked > 0 ? "SUCCEEDED" : "SKIPPED";
        }

        String failureCode() {
            return failed > 0 ? "VALIDATION_ATTEMPT_FAILED" : "VALIDATION_INCONCLUSIVE";
        }
    }

    private static SecretJobFailureCode retryCode(String code) {
        if ("GITHUB_ACCESS_DENIED".equals(code) || "INVALID_APPROVED_SCOPE".equals(code)) {
            return SecretJobFailureCode.SOURCE_ACCESS_DENIED;
        }
        if ("GITHUB_RATE_LIMITED".equals(code)) return SecretJobFailureCode.SOURCE_RATE_LIMITED;
        return SecretJobFailureCode.SOURCE_UNAVAILABLE;
    }

    private static boolean retryable(String code) {
        return !"GITHUB_ACCESS_DENIED".equals(code) && !"INVALID_APPROVED_SCOPE".equals(code)
                && !"GITHUB_PATH_NOT_FOUND".equals(code);
    }

    private record Scope(long id, String approvedRef, String historyLimit, boolean enabled,
                         long connectionVersion, long runVersion, String connectionStatus, long revision, Long capturedRevision) { }
    private record ScopeResult(boolean usable, int objectCount, int gapCount, String failureCode) { }
}
