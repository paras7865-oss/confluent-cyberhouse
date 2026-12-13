-- Known bad addresses. Upsert, keyed by indicator, so the latest row per address is the truth.
-- Enable a Lightning Table on this: the agent looks addresses up here before it decides, and a row
-- added during the demo (`uv run threat-intel add`, or the dashboard button) changes its next decision.
CREATE TABLE IF NOT EXISTS `threat_intel` (
  `indicator` STRING COMMENT 'IP address known to be bad',
  `category` STRING COMMENT 'What it is, e.g. command-and-control server',
  `note` STRING COMMENT 'Where the information came from',
  `added_by` STRING COMMENT 'threat feed, or the analyst who added it',
  PRIMARY KEY (`indicator`) NOT ENFORCED
) DISTRIBUTED BY (`indicator`) INTO 1 BUCKETS
WITH (
  'changelog.mode' = 'upsert',
  'connector' = 'confluent',
  'kafka.consumer.isolation-level' = 'read-uncommitted',
  'scan.startup.mode' = 'earliest-offset',
  'value.format' = 'avro-registry'
);
