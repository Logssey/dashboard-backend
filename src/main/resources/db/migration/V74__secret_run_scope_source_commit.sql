-- GitHub 검사가 실제로 읽은 커밋을 남긴다.
-- 발견 위치 링크가 움직이는 브랜치가 아니라 검사 시점의 파일을 가리키게 하기 위한 값이며,
-- 커밋 SHA는 비밀 값이 아니다. 이전 실행은 값이 없으므로 기존처럼 브랜치 링크를 쓴다.
ALTER TABLE secret_run_scopes
    ADD COLUMN source_commit_sha VARCHAR(64)
        CONSTRAINT ck_secret_run_scope_source_commit_sha
        CHECK (source_commit_sha IS NULL OR source_commit_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$');
