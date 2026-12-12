-- Step 4: signals. The windows worth an agent's attention, each with the entity's profile attached.
--
-- Identity signals, a threat hit and an outbound spike are signals at once. The standing network
-- conditions (port scan, fan-out to internal hosts, high outbound volume) are re-checked every
-- 15 seconds (15 minutes at the office), so a half-hour scan produces a few signals, not one per window.
--
-- NEW_COUNTRY and NEW_DEVICE need the profile, so they are decided here, not in step 3.
--
-- The profile comes from a LATERAL SNAPSHOT join: Flink loads entity_profile, treats it as loaded
-- once it has been quiet for 10 seconds, then joins each window once. Expect the first signals
-- about 10 seconds after this statement starts.
CREATE TABLE `entity_signals` DISTRIBUTED INTO 1 BUCKETS WITH ('changelog.mode' = 'append', 'kafka.consumer.isolation-level' = 'read-uncommitted') AS
SELECT
  f.entity_id,
  f.office_clock,
  f.window_start,
  CONCAT_WS(', ',
    CASE WHEN f.login_failures >= 3 THEN 'FAILED_LOGINS' END,
    CASE WHEN f.mfa_denied >= 3 THEN 'MFA_FATIGUE' END,
    CASE WHEN f.login_country IS NOT NULL AND POSITION(f.login_country IN p.usual_countries) = 0 THEN 'NEW_COUNTRY' END,
    CASE WHEN f.login_device IS NOT NULL AND POSITION(f.login_device IN p.known_devices) = 0 THEN 'NEW_DEVICE' END,
    CASE WHEN f.api_keys_created > 0 THEN 'API_KEY_CREATED' END,
    CASE WHEN f.roles_granted > 0 THEN 'ROLE_GRANTED' END,
    CASE WHEN f.audit_disabled > 0 THEN 'AUDIT_LOGGING_DISABLED' END,
    CASE WHEN f.download_mb >= 1000 THEN 'BULK_DOWNLOAD' END,
    CASE WHEN f.distinct_dst_ports >= 15 THEN 'PORT_SCAN' END,
    CASE WHEN f.distinct_internal_dsts >= 15 THEN 'LATERAL_FANOUT' END,
    CASE WHEN f.is_outbound_spike THEN 'OUTBOUND_SPIKE' END,
    CASE WHEN f.mb_out_external >= 2000 THEN 'HIGH_OUTBOUND' END,
    CASE WHEN f.threat_hits > 0 THEN 'THREAT_HIT' END
  ) AS signals,
  f.login_failures,
  f.login_successes,
  f.login_country,
  f.login_device,
  f.mfa_denied,
  f.mfa_approved,
  f.download_mb,
  f.distinct_dst_ports,
  f.distinct_internal_dsts,
  f.denied_connections,
  f.mb_out_external,
  f.expected_max_mb_out,
  f.top_external_dst,
  f.threat_hits,
  f.login_failures_so_far,
  f.mfa_denied_so_far,
  f.iam_changes_so_far,
  f.denied_connections_so_far,
  f.threat_hits_so_far,
  p.entity_type,
  p.display_name,
  p.department,
  p.criticality,
  p.privileged,
  p.usual_countries,
  p.known_devices,
  p.expected_behaviour
FROM `entity_features` /*+ OPTIONS('scan.startup.mode'='earliest-offset') */ AS f
JOIN LATERAL SNAPSHOT(
  input => TABLE `entity_profile`,
  on_time => DESCRIPTOR($rowtime),
  load_completed_idle_timeout => INTERVAL '10' SECOND
) AS p ON f.entity_id = p.entity_id
WHERE f.login_failures >= 3
   OR f.mfa_denied >= 3
   OR (f.login_country IS NOT NULL AND POSITION(f.login_country IN p.usual_countries) = 0)
   OR (f.login_device IS NOT NULL AND POSITION(f.login_device IN p.known_devices) = 0)
   OR f.api_keys_created > 0
   OR f.roles_granted > 0
   OR f.audit_disabled > 0
   OR f.download_mb >= 1000
   OR f.is_outbound_spike
   OR f.threat_hits > 0
   OR (
     (f.distinct_dst_ports >= 15 OR f.distinct_internal_dsts >= 15 OR f.mb_out_external >= 2000)
     AND MOD(EXTRACT(SECOND FROM f.window_start), 15) = 0
   );
