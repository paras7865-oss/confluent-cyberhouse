-- One row per user, service account or host: what the organisation expects of it. Upsert, keyed by
-- entity_id, so the latest row per entity is the profile. This is a table to enable a Lightning Table on.
CREATE TABLE IF NOT EXISTS `entity_profile` (
  `entity_id` STRING COMMENT 'User name, service account name, or host IP address',
  `entity_type` STRING COMMENT 'user, service_account or host',
  `display_name` STRING COMMENT 'Name people know the entity by (a person or a hostname)',
  `department` STRING COMMENT 'Department that owns the entity',
  `criticality` STRING COMMENT 'How much damage a compromise would do: low, medium or high',
  `privileged` BOOLEAN COMMENT 'Whether the entity holds administrative rights',
  `usual_countries` STRING COMMENT 'Comma-separated ISO codes the entity normally logs in from; empty for hosts',
  `known_devices` STRING COMMENT 'Comma-separated device IDs the entity normally uses; empty for hosts',
  `expected_behaviour` STRING COMMENT 'Approved travel, scheduled jobs and authorised activity, in plain words',
  PRIMARY KEY (`entity_id`) NOT ENFORCED
) DISTRIBUTED BY (`entity_id`) INTO 1 BUCKETS
WITH (
  'changelog.mode' = 'upsert',
  'connector' = 'confluent',
  'kafka.consumer.isolation-level' = 'read-uncommitted',
  'scan.startup.mode' = 'earliest-offset',
  'value.format' = 'avro-registry'
);
