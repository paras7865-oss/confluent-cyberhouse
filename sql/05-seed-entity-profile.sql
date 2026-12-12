-- The nine entity profiles. Rendered from cyberhouse/entities.py: edit the profiles there,
-- then run `uv run setup-tables --write-seed`. Running this again is harmless (upsert by entity_id).
INSERT INTO `entity_profile` VALUES
  ('asha.rao', 'user', 'Asha Rao', 'Sales', 'medium', FALSE, 'IN', 'LT-ASHA-01', 'Approved business travel to Singapore (SG) from 10 to 14 December; works from her own laptop'),
  ('vikram.nair', 'user', 'Vikram Nair', 'Engineering', 'medium', FALSE, 'IN', 'LT-VIKRAM-02', 'Office hours 09:00-18:00 IST; no travel planned'),
  ('meera.iyer', 'user', 'Meera Iyer', 'Finance', 'high', FALSE, 'IN', 'LT-MEERA-01', 'Office hours 09:00-18:00 IST; no travel planned; reads finance reports, a few MB at a time'),
  ('rohan.das', 'user', 'Rohan Das', 'HR', 'medium', FALSE, 'IN', 'LT-ROHAN-03', 'Office hours 09:00-18:00 IST; no travel planned'),
  ('svc-deploy', 'service_account', 'CI/CD deploy account', 'Platform', 'high', TRUE, 'IN', 'ci-runner-01', 'Deploys applications from ci-runner-01; never changes audit, logging or IAM settings'),
  ('10.0.5.23', 'host', 'fin-ws-023', 'Finance', 'high', FALSE, '', '', 'Finance workstation; talks to the file server 10.0.1.10 and to SaaS sites over 443, a few MB at a time'),
  ('10.0.5.31', 'host', 'hr-ws-011', 'HR', 'medium', FALSE, '', '', 'HR workstation; talks to the file server 10.0.1.10 and to SaaS sites over 443, a few MB at a time'),
  ('10.0.9.10', 'host', 'backup-srv-01', 'Platform', 'high', FALSE, '', '', 'Backup server; offsite backup to 203.0.113.50 every day between 09:00 and 10:00, about 1 GB per minute'),
  ('10.0.2.5', 'host', 'sec-scanner-01', 'Security', 'medium', FALSE, '', '', 'Authorised vulnerability scanner; scans every port on 10.0.0.0/16 every day between 09:30 and 10:30');
