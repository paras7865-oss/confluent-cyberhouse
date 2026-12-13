-- Step 3: features and detection. One row per entity per 5-second window (5 minutes at the office).
--
-- Flink does the detecting here; the agent only judges what Flink flags.
--   counts per window   failed logins, denied MFA prompts, IAM changes, denied connections,
--                       distinct ports and internal hosts touched, megabytes sent out, megabytes downloaded
--   is_outbound_spike   ML_DETECT_ANOMALIES (ARIMA) on megabytes sent to external addresses: a jump
--                       above what this entity's own recent history predicts, and at least 500 MB
--   *_so_far            running totals since the pipeline started. They are how a later signal
--                       carries the entity's history: a new API key means something different
--                       after 20 failed logins and 4 denied MFA prompts.
--
-- The detector says nothing for an entity's first 12 windows (one minute), which is why the
-- simulator starts at 08:00, an hour at the office before anything scripted happens.
CREATE TABLE `entity_features` DISTRIBUTED INTO 1 BUCKETS WITH ('changelog.mode' = 'append', 'kafka.consumer.isolation-level' = 'read-uncommitted') AS
WITH windowed AS (
  SELECT
    window_start, window_end, window_time, entity_id,
    MAX(office_clock) AS office_clock,
    COUNT(*) AS `events`,
    SUM(CASE WHEN event_class = 'LOGIN_FAILURE' THEN 1 ELSE 0 END) AS login_failures,
    SUM(CASE WHEN event_class = 'LOGIN_SUCCESS' THEN 1 ELSE 0 END) AS login_successes,
    MAX(CASE WHEN event_class = 'LOGIN_SUCCESS' THEN country END) AS login_country,
    MAX(CASE WHEN event_class = 'LOGIN_SUCCESS' THEN device_id END) AS login_device,
    SUM(CASE WHEN event_class = 'MFA_DENIED' THEN 1 ELSE 0 END) AS mfa_denied,
    SUM(CASE WHEN event_class = 'MFA_APPROVED' THEN 1 ELSE 0 END) AS mfa_approved,
    SUM(CASE WHEN event_class = 'API_KEY_CREATED' THEN 1 ELSE 0 END) AS api_keys_created,
    SUM(CASE WHEN event_class = 'ROLE_GRANTED' THEN 1 ELSE 0 END) AS roles_granted,
    SUM(CASE WHEN event_class = 'AUDIT_LOGGING_DISABLED' THEN 1 ELSE 0 END) AS audit_disabled,
    CAST(SUM(CASE WHEN event_class = 'DATA_DOWNLOAD' THEN `bytes` ELSE 0 END) AS DOUBLE) / 1000000 AS download_mb,
    COUNT(DISTINCT CASE WHEN event_class IN ('CONN_ALLOW', 'CONN_DENY') THEN dst_port END) AS distinct_dst_ports,
    COUNT(DISTINCT CASE WHEN event_class IN ('CONN_ALLOW', 'CONN_DENY') AND is_internal_dst THEN dst_ip END) AS distinct_internal_dsts,
    SUM(CASE WHEN event_class = 'CONN_DENY' THEN 1 ELSE 0 END) AS denied_connections,
    CAST(SUM(CASE WHEN event_class = 'CONN_ALLOW' AND NOT is_internal_dst THEN `bytes` ELSE 0 END) AS DOUBLE) / 1000000 AS mb_out_external,
    MAX(CASE WHEN event_class = 'CONN_ALLOW' AND NOT is_internal_dst AND `bytes` >= 100000000 THEN dst_ip END) AS top_external_dst,
    SUM(CASE WHEN event_class = 'THREAT' THEN 1 ELSE 0 END) AS threat_hits
  FROM TABLE(TUMBLE(TABLE `security_events`, DESCRIPTOR(event_time), INTERVAL '5' SECOND))
  GROUP BY window_start, window_end, window_time, entity_id
),
scored AS (
  SELECT *,
    ML_DETECT_ANOMALIES(mb_out_external, window_time,
      JSON_OBJECT('minTrainingSize' VALUE 12, 'maxTrainingSize' VALUE 60, 'confidencePercentage' VALUE 99.9, 'enableStl' VALUE FALSE))
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS spike,
    SUM(login_failures)
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS login_failures_so_far,
    SUM(mfa_denied)
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS mfa_denied_so_far,
    SUM(api_keys_created + roles_granted + audit_disabled)
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS iam_changes_so_far,
    SUM(denied_connections)
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS denied_connections_so_far,
    SUM(threat_hits)
      OVER (PARTITION BY entity_id ORDER BY window_time RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS threat_hits_so_far
  FROM windowed
)
SELECT
  entity_id,
  office_clock,
  window_start,
  `events`,
  login_failures,
  login_successes,
  login_country,
  login_device,
  mfa_denied,
  mfa_approved,
  api_keys_created,
  roles_granted,
  audit_disabled,
  ROUND(download_mb, 1) AS download_mb,
  distinct_dst_ports,
  distinct_internal_dsts,
  denied_connections,
  ROUND(mb_out_external, 1) AS mb_out_external,
  top_external_dst,
  threat_hits,
  ROUND(spike.upper_bound, 1) AS expected_max_mb_out,
  CASE WHEN spike.is_anomaly AND spike.actual_value > spike.upper_bound AND mb_out_external >= 500 THEN true ELSE false END AS is_outbound_spike,
  login_failures_so_far,
  mfa_denied_so_far,
  iam_changes_so_far,
  denied_connections_so_far,
  threat_hits_so_far
FROM scored;
