-- Step 6: the connection from Flink to the Real-Time Context Engine, the MCP server in front of
-- your Lightning Tables. `uv run pipeline` fills in the three ${...} values from .env (the Global
-- API key deploy created) and deletes this statement once it has run, so the secret does not stay
-- in the statement history. Pasting this into a SQL workspace: replace the three values yourself.
CREATE CONNECTION IF NOT EXISTS `cyber_rtce`
WITH (
  'type' = 'mcp_server',
  'endpoint' = '${LIGHTNING_MCP_ENDPOINT}',
  'username' = '${LIGHTNING_API_KEY}',
  'password' = '${LIGHTNING_API_SECRET}',
  'transport-type' = 'STREAMABLE_HTTP'
);
