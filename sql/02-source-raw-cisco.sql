-- Cisco ASA firewall logs as `uv run log-sim` produces them: one row per connection, with ASA
-- field names and message IDs. Deliberately a different shape from `raw_paloalto`: pipeline/02
-- maps both to one schema.
CREATE TABLE IF NOT EXISTS `raw_cisco` (
  `hostname` STRING COMMENT 'Firewall that logged the event',
  `message_id` STRING COMMENT 'ASA message ID: 302014 = connection closed (permitted), 106023 = denied by ACL',
  `src_ip` STRING COMMENT 'Source IP address',
  `dst_ip` STRING COMMENT 'Destination IP address',
  `dst_port` INT COMMENT 'Destination port',
  `protocol` STRING COMMENT 'tcp or udp',
  `acl_action` STRING COMMENT 'permit or deny',
  `bytes` BIGINT COMMENT 'Bytes transferred in the connection (0 when denied)',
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
