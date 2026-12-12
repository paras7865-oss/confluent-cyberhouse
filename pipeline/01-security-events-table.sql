-- Step 1: the common schema. Every log source is mapped into this one table, so nothing downstream
-- knows or cares which vendor a log came from. Adding a vendor means adding one SELECT to step 2.
--
-- Only structured fields are kept. Free text an attacker can influence (threat names, resource
-- paths, application names) stays in the raw topics and never reaches the agent.
--
-- A plain CREATE TABLE, not CREATE TABLE AS, so the table has its own watermark on event_time:
-- step 3 windows on it.
CREATE TABLE IF NOT EXISTS `security_events` (
  `event_time` TIMESTAMP(3) COMMENT 'Wall-clock time the event was produced',
  `office_clock` STRING COMMENT 'Simulated local time of the event, HH:mm',
  `log_source` STRING COMMENT 'paloalto, cisco or identity',
  `entity_id` STRING COMMENT 'Who the event is about: the source IP for firewall logs, the user for identity logs',
  `event_class` STRING COMMENT 'CONN_ALLOW, CONN_DENY, THREAT, or the identity event type',
  `dst_ip` STRING COMMENT 'Destination IP address (firewall logs)',
  `dst_port` INT COMMENT 'Destination port (firewall logs)',
  `is_internal_dst` BOOLEAN COMMENT 'Whether the destination is inside 10.0.0.0/8',
  `bytes` BIGINT COMMENT 'Bytes sent by the source, or bytes downloaded',
  `country` STRING COMMENT 'ISO country code of the request (identity logs)',
  `device_id` STRING COMMENT 'Device the identity provider recognised (identity logs)',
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
