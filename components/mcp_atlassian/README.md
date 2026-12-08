# mcp_atlassian

Connects the agents to the team's own mcp-atlassian server
(github.com/sooperset/mcp-atlassian) for Jira. aij runs nothing here: the
server is the team's, reached over streamable HTTP.

- `JIRA_MCP_URL`: the server's endpoint, e.g. `https://mcp-atlassian.example/mcp`.
  Unset: aij leaves the server out of the rendered config, and the agents
  work without Jira.
- `JIRA_MCP_AUTH`: the whole `Authorization` header value, e.g.
  `Token <personal access token>` (Jira Server/Data Center). Leave it unset
  if the server holds its own credentials.

Tool names are `atlassian_<tool>` (e.g. `atlassian_jira_get_issue`); the
server name is this component's name. Which agent may use which tool is set
in `opencode-config_compiler/opencode.json`: all `atlassian_*` tools are
denied, Jira reading is allowed for taskmaster, investigator, architect,
developer and perf-analyst, and only the taskmaster may comment, after the
operator's OK. How to change that: docs/guide/jira.md.
