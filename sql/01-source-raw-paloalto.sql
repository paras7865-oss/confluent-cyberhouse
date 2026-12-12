-- Palo Alto firewall logs as `uv run log-sim` produces them: one row per session or threat event,
-- with PAN-OS field names. In production this topic is fed by a syslog collector, not the simulator.
-- Flink creates the topic and registers the Avro schema, so the simulator needs no schema of its own.
CREATE TABLE IF NOT EXISTS `raw_paloalto` (
  `device_name` STRING COMMENT 'Firewall that logged the event',
  `log_type` STRING COMMENT 'TRAFFIC or THREAT',
  `src` STRING COMMENT 'Source IP address',
  `dst` STRING COMMENT 'Destination IP address',
  `dport` INT COMMENT 'Destination port',
  `app` STRING COMMENT 'Application the firewall identified, e.g. ssl, ms-rdp',
  `action` STRING COMMENT 'allow, deny or alert',
  `bytes_sent` BIGINT COMMENT 'Bytes sent by the source in the session',
  `bytes_received` BIGINT COMMENT 'Bytes received by the source in the session',
  `threat_name` STRING COMMENT 'Signature name on THREAT logs, empty otherwise',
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
