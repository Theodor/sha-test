# Jira

The agents reach Jira through your team's own mcp-atlassian server
(github.com/sooperset/mcp-atlassian). aij does not run that server; the
`mcp_atlassian` component connects to it.

## Connect

Set two variables before `aij up`: as files of those names in
`$PROJ_HOME/.aij/secrets/` (mode 0600; every `aij up` reads them), or
exported in the shell that runs `aij up`. aij does not ask for them.

| Variable | Value |
|---|---|
| `JIRA_MCP_URL` | the server's endpoint, e.g. `https://mcp-atlassian.example/mcp` |
| `JIRA_MCP_AUTH` | the whole `Authorization` header, e.g. `Token <personal access token>`; leave it unset if the server holds its own credentials |

`aij check` tells whether the server answers and accepts the token.

While `JIRA_MCP_URL` is unset, aij leaves the server out and the agents work
without Jira. (OpenCode would otherwise load none of the team's agents: an
empty server URL makes its whole configuration invalid.)

## Who may do what

| Agent | Jira |
|---|---|
| taskmaster | reads tickets; **posts comments, each one after your OK** |
| investigator, architect, developer, perf-analyst | read tickets (issue, search, changelog, attachments, development info) |
| reviewer, censor, tester | nothing: they judge the work against the approved plan, not the ticket |

Nobody changes status, creates, edits, assigns or links tickets, logs work,
or touches Confluence. When the taskmaster posts, OpenCode shows you the
comment and waits; a run with nobody to answer (`opencode run`) refuses the
post, and the taskmaster puts the text in its final report instead.

The taskmaster comments at two points at most: when you approve the route
and plan, and with the final receipt. Each comment says it comes from the
agents and is recorded in the task's `worklog.md` as a `Jira comment:` line.

## Change it

Your choice goes in `opencode.local.json` (see [customize.md](customize.md));
the last matching rule wins, so these rules override the team's.

No posting at all (the taskmaster still reads; the text it would post goes in
its final report):

```json
{ "agents": { "taskmaster": { "permissions+": [
  { "action": "atlassian_jira_add_comment", "resource": "*", "effect": "deny" }
] } } }
```

Posting without asking:

```json
{ "agents": { "taskmaster": { "permissions+": [
  { "action": "atlassian_jira_add_comment", "resource": "*", "effect": "allow" }
] } } }
```

Let the taskmaster move a ticket's status too, after your OK:

```json
{ "agents": { "taskmaster": { "permissions+": [
  { "action": "atlassian_jira_get_transitions", "resource": "*", "effect": "allow" },
  { "action": "atlassian_jira_transition_issue", "resource": "*", "effect": "ask" }
] } } }
```

Let the reviewer read tickets too:

```json
{ "agents": { "reviewer": { "permissions+": [
  { "action": "atlassian_jira_get_*", "resource": "*", "effect": "allow" },
  { "action": "atlassian_jira_search*", "resource": "*", "effect": "allow" }
] } } }
```

Tool names are `atlassian_` plus the server's tool name, e.g.
`atlassian_jira_get_issue`; the server's list is in its tools reference.

## What the rules do not stop

These rules decide which tools OpenCode gives each agent. They do not stop a
program run from an agent's shell: an agent allowed `python` or `curl` could
read `JIRA_MCP_AUTH` from the environment and call the server directly. If
posting must be impossible rather than just not offered, make it so on the
Jira side: give the agents a token whose account may only read (or only read
and comment), or have the team's server run with `READ_ONLY_MODE=true` for
it.
