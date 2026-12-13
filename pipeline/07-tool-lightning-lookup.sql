-- Step 7: the agent's one tool. queryData runs a read-only query on a Lightning Table and returns
-- the current rows. Nothing else on the MCP server is allowed.
CREATE TOOL IF NOT EXISTS `lightning_lookup`
USING CONNECTION `cyber_rtce`
WITH (
  'type' = 'mcp',
  'allowed_tools' = 'queryData',
  'request_timeout' = '30'
);
