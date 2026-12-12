-- Identity-provider and cloud audit events as `uv run log-sim` produces them: logins, MFA prompts,
-- IAM changes and data downloads, one row per event.
CREATE TABLE IF NOT EXISTS `raw_identity` (
  `user_id` STRING COMMENT 'User or service account the event is about',
  `event_type` STRING COMMENT 'LOGIN_FAILURE, LOGIN_SUCCESS, MFA_DENIED, MFA_APPROVED, API_KEY_CREATED, ROLE_GRANTED, AUDIT_LOGGING_DISABLED or DATA_DOWNLOAD',
  `source_ip` STRING COMMENT 'IP address the request came from',
  `country` STRING COMMENT 'ISO country code the source IP geolocates to',
  `device_id` STRING COMMENT 'Device the identity provider recognised, empty before a login succeeds',
  `resource` STRING COMMENT 'What was touched, e.g. a bucket or an IAM path; empty for logins',
  `bytes` BIGINT COMMENT 'Bytes downloaded (DATA_DOWNLOAD only, otherwise 0)',
  `office_clock` STRING COMMENT 'Simulated local time of the event, HH:mm (one real second is one simulated minute)',
  `event_time` TIMESTAMP(3) COMMENT 'Wall-clock time the event was produced',
  WATERMARK FOR `event_time` AS `event_time` - INTERVAL '5' SECOND
)
DISTRIBUTED INTO 1 BUCKETS
WITH (
  'changelog.mode' = 'append',
  'connector' = 'confluent',
  'kafka.consumer.isolation-level' = 'read-uncommitted',
  'scan.startup.mode' = 'earliest-offset',
  'value.format' = 'avro-registry'
);
