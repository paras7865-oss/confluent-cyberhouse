-- Known bad addresses to start with. Rendered from cyberhouse/intel.py: edit SEED there,
-- then run `uv run setup-tables --write-seed`. Running this again is harmless (upsert by indicator).
INSERT INTO `threat_intel` VALUES
  ('198.51.100.77', 'command-and-control server', 'Reported by the national CERT in November as infrastructure of an active intrusion set', 'threat feed'),
  ('192.0.2.222', 'phishing host', 'Credential-harvesting pages imitating a bank login', 'threat feed'),
  ('203.0.113.180', 'malware distribution', 'Hosts second-stage payloads', 'threat feed');
