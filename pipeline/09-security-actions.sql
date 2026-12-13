-- Step 9: run the agent on every signal and split its answer into columns.
-- context_used is the agent's own account of what its Lightning Table lookups returned.
-- raw_response keeps the full answer, for when a column comes back NULL.
CREATE TABLE `security_actions` DISTRIBUTED INTO 1 BUCKETS WITH ('changelog.mode' = 'append', 'kafka.consumer.isolation-level' = 'read-uncommitted') AS
SELECT
  s.entity_id,
  s.display_name,
  s.entity_type,
  s.criticality,
  s.office_clock,
  s.signals,
  s.top_external_dst,
  TRIM(REGEXP_EXTRACT(r.response, '\*{0,2}Decision:\*{0,2}\s*([A-Z_]+)', 1)) AS decision,
  TRIM(REGEXP_EXTRACT(r.response, '\*{0,2}Attack Stage:\*{0,2}\s*([^\n]+)', 1)) AS attack_stage,
  TRIM(REGEXP_EXTRACT(r.response, '\*{0,2}Reason:\*{0,2}\s*([^\n]+)', 1)) AS reason,
  NULLIF(TRIM(REGEXP_EXTRACT(r.response, '\*{0,2}Recommended Action:\*{0,2}\s*([^\n]+)', 1)), 'N/A') AS recommended_action,
  TRIM(REGEXP_EXTRACT(r.response, '\*{0,2}Context Used:\*{0,2}\s*([^\n]+)', 1)) AS context_used,
  r.agent_status,
  r.response AS raw_response
FROM `entity_signals` /*+ OPTIONS('scan.startup.mode'='earliest-offset') */ AS s,
LATERAL TABLE(AI_RUN_AGENT(
  'cyber_sentinel',
  CONCAT(
    'SIGNAL for ', s.entity_type, ' ', s.entity_id, ' (', s.display_name, ') at ', s.office_clock, ' (time at the office)\n',
    'Signals raised: ', s.signals, '\n',
    '\nTHIS WINDOW (five minutes at the office):\n',
    '  Failed logins: ', CAST(s.login_failures AS STRING), '  Successful logins: ', CAST(s.login_successes AS STRING), '\n',
    '  Login country: ', COALESCE(s.login_country, 'no login'), '  Login device: ', COALESCE(s.login_device, 'no login'), '\n',
    '  Denied MFA prompts: ', CAST(s.mfa_denied AS STRING), '  Approved MFA prompts: ', CAST(s.mfa_approved AS STRING), '\n',
    '  Downloaded: ', CAST(s.download_mb AS STRING), ' MB\n',
    '  Distinct destination ports: ', CAST(s.distinct_dst_ports AS STRING),
    '  Distinct internal hosts contacted: ', CAST(s.distinct_internal_dsts AS STRING),
    '  Denied connections: ', CAST(s.denied_connections AS STRING), '\n',
    '  Sent to external addresses: ', CAST(s.mb_out_external AS STRING), ' MB (history predicted at most ',
    COALESCE(CAST(s.expected_max_mb_out AS STRING), 'not available yet'), ' MB)\n',
    '  Largest external destination: ', COALESCE(s.top_external_dst, 'none above 100 MB'), '\n',
    '  Threat signature hits: ', CAST(s.threat_hits AS STRING), '\n',
    '\nRUNNING TOTALS TODAY (up to and including this window):\n',
    '  Failed logins: ', CAST(s.login_failures_so_far AS STRING), '\n',
    '  Denied MFA prompts: ', CAST(s.mfa_denied_so_far AS STRING), '\n',
    '  IAM changes (API keys, role grants, audit logging switched off): ', CAST(s.iam_changes_so_far AS STRING), '\n',
    '  Denied connections: ', CAST(s.denied_connections_so_far AS STRING), '\n',
    '  Threat signature hits: ', CAST(s.threat_hits_so_far AS STRING), '\n',
    '\nENTITY PROFILE:\n',
    '  Department: ', s.department, '  Criticality: ', s.criticality, '  Privileged: ', CAST(s.privileged AS STRING), '\n',
    '  Usual login countries: ', COALESCE(NULLIF(s.usual_countries, ''), 'not applicable'), '\n',
    '  Known devices: ', COALESCE(NULLIF(s.known_devices, ''), 'not applicable'), '\n',
    '  Expected behaviour: ', s.expected_behaviour
  ),
  CONCAT(REPLACE(s.entity_id, '.', '-'), '-', DATE_FORMAT(s.window_start, 'yyyyMMddHHmmss'))
)) AS r(agent_status, response);
