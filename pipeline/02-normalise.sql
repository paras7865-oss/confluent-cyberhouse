-- Step 2: normalise. One SELECT per vendor maps its own field names and codes to the common schema.
--   Palo Alto   src / dst / dport / action allow|deny / log_type THREAT
--   Cisco ASA   src_ip / dst_ip / dst_port / acl_action permit|deny
--   Identity    user_id / event_type / country / device_id
-- This statement keeps running; it is the only place that knows the vendor formats.
-- `bytes` is always in backticks: BYTES is a reserved word in Flink SQL.
INSERT INTO `security_events`
SELECT
  event_time,
  office_clock,
  'paloalto' AS log_source,
  src AS entity_id,
  CASE WHEN log_type = 'THREAT' THEN 'THREAT' WHEN action = 'allow' THEN 'CONN_ALLOW' ELSE 'CONN_DENY' END AS event_class,
  dst AS dst_ip,
  dport AS dst_port,
  dst LIKE '10.%' AS is_internal_dst,
  bytes_sent AS `bytes`,
  CAST(NULL AS STRING) AS country,
  CAST(NULL AS STRING) AS device_id
FROM `raw_paloalto`
UNION ALL
SELECT
  event_time,
  office_clock,
  'cisco' AS log_source,
  src_ip AS entity_id,
  CASE WHEN acl_action = 'permit' THEN 'CONN_ALLOW' ELSE 'CONN_DENY' END AS event_class,
  dst_ip,
  dst_port,
  dst_ip LIKE '10.%' AS is_internal_dst,
  `bytes`,
  CAST(NULL AS STRING) AS country,
  CAST(NULL AS STRING) AS device_id
FROM `raw_cisco`
UNION ALL
SELECT
  event_time,
  office_clock,
  'identity' AS log_source,
  user_id AS entity_id,
  event_type AS event_class,
  CAST(NULL AS STRING) AS dst_ip,
  CAST(NULL AS INT) AS dst_port,
  FALSE AS is_internal_dst,
  `bytes`,
  country,
  device_id
FROM `raw_identity`;
