-- Team decision: S3 object locations and IAM inventory keys are private (BOUNDED).
-- Fill locations recorded before the collectors wrote this. The occurrence trigger queues
-- a new severity assessment for every changed row.
UPDATE secret_occurrences o SET exposure_range = 'BOUNDED'
FROM secret_connection_scopes s
WHERE s.scope_id = o.scope_id AND s.content_type = 'AWS_S3_OBJECT_CONTENT'
  AND o.exposure_range = 'UNKNOWN';

UPDATE secret_occurrences o SET exposure_range = 'BOUNDED'
FROM secret_credential_sets c
WHERE c.credential_set_id = o.credential_set_id
  AND c.issuer = 'AWS' AND c.credential_type = 'AWS_IAM_ACCESS_KEY'
  AND c.component_state = 'METADATA_ONLY'
  AND o.exposure_range = 'UNKNOWN';
