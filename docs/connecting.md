# Connecting an MCP client

The plugin serves its own MCP server at `https://<site>/wp-json/audit-reader/mcp` (HTTP transport). It lists exactly these read-only tools:

| Tool | Purpose |
|------|---------|
| `wp-audit-reader-self-check` | plugin version, tree hash of its files, role, abilities, settings change (call first; compare `tree_hash` with the release) |
| `wp-audit-reader-environment` | versions, PHP directives, security constants, pending core updates |
| `wp-audit-reader-plugins-themes` | inventory of plugins, mu-plugins, drop-ins and themes with WordPress.org status and risk flags (batched) |
| `wp-audit-reader-core-integrity` | core files against official checksums (batched) |
| `wp-audit-reader-plugin-integrity` | plugins against WordPress.org checksums, hashes for the rest (batched) |
| `wp-audit-reader-suspicious-files` | PHP in uploads, double extensions, hidden files, code patterns (batched) |
| `wp-audit-reader-content-scan` | injected links, embeds and hidden spam in content (batched) |
| `wp-audit-reader-configuration` | .htaccess and robots.txt (redacted), permissions, exposed leftovers, REST/XML-RPC, Site Health, consent managers |
| `wp-audit-reader-users-access` | users, roles, last logins, sessions, access risks (no hashes, e-mail only if enabled) |

Every tool is annotated read-only and non-destructive. The adapter's default server (`mcp-adapter-default-server`, with its generic discover and execute tools) is switched off by this plugin.

## Prerequisites

1. WordPress 6.9 or newer with the MCP Adapter plugin active.
2. Access enabled by an administrator (it is off by default).
3. A user with the `audit_reader` role and an Application Password, see `audit-reader-user.md`.

## Claude Code

```bash
claude mcp add --transport http wp-audit-reader https://example.org/wp-json/audit-reader/mcp --header "Authorization: Basic $(printf '%s' 'audit-agent:APPLICATION PASSWORD' | base64)"
```

## ChatGPT and other connectors that need OAuth

Some AI services (ChatGPT) cannot send a fixed Authorization header and sign in with OAuth instead. This is off by default.

1. In Tools, Audit Reader, tick **Allow AI connectors to sign in with OAuth** and save. Access must be on too.
2. Click **Check that the discovery document is reachable**. AI services fetch `/.well-known/oauth-authorization-server` from the root of the site; a web server rule or redirect for `/.well-known/` can block it. WordPress installed in a subdirectory cannot serve it.
3. Create a user with the `audit_reader` role (no Application Password is needed for this route).
4. In the AI service, add a custom connector with the server URL shown on the page (`https://example.org/wp-json/audit-reader/mcp`) and choose OAuth. The service registers itself and opens a WordPress screen; sign in as an administrator, choose the audit reader account and press Allow.
5. Authorizations are listed on the same page and can be revoked one by one or all at once. Switching OAuth or access off revokes all of them; deleting the account revokes its authorizations.

What it does: access tokens last one hour, refresh tokens 30 days and work once (reusing one revokes the authorization). Only the hashes of tokens are stored. A token works on the MCP endpoint only and acts as the chosen audit reader account, with the same single capability, rate limits, IP allowlist and kill switch as an Application Password. Redirect addresses are limited to chatgpt.com, chat.openai.com, platform.openai.com, claude.ai, claude.com and loopback addresses for local clients.

## Cloud task

Store `user:application-password` in the task environment variable `WP_AUDIT_<site>` and build the header `Authorization: Basic <base64>` from it at run time. Never put it in a repository or in Notion.

## Batched tools

Tools that report `truncated: true` return a `next_cursor`. Call the same tool again with `cursor` set to that value until `truncated` is false.

## Notes

- Only HTTPS is accepted (HTTP only when `WP_ENVIRONMENT_TYPE` is `local`).
- Denials keep their status: 401 unauthenticated, 403 refused (disabled, wrong user, cookie session, address), 429 rate limited.
- The MCP Adapter keeps session records for the connected user; this is the adapter's behaviour, not a feature of this plugin.
