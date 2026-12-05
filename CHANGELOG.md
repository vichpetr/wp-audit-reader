# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Optional updates from GitHub Releases for the GitHub build (off by default, administrator-started only): a release is offered only when its `release.json` carries a valid Ed25519 signature and installs only when the ZIP's SHA-256 matches it; the release workflow signs the manifest when the `RELEASE_SIGNING_KEY` secret is set.
- Optional known-vulnerability lookup for plugins and themes through WPScan (off until an API key is set in the settings or `WPAR_WPSCAN_API_KEY`): only the slug and version are sent, answers are cached for 12 hours and any failure pauses queries for an hour.
- Optional read-only REST routes (`GET /wp-json/audit-reader/v1/<tool>`), off by default, with the same checks as MCP; other methods answer 405.
- `cron`, `database` and `debug-log` read-only tools: scheduled events without arguments, database size and bloat by names and sizes, and the redacted tail of `debug.log`.
- Project skeleton.
- Seven read-only audit abilities, a dedicated MCP server, administration page with kill switch and request log.
- Release workflow: ZIP, SHA-256 checksums and a tree hash for self-checks.
- OAuth access tokens for remote AI connectors (off by default): hashed token storage and Bearer authentication on the MCP endpoint only.
- OAuth discovery documents, client registration (RFC 7591) and the 401 challenge, off by default; redirect addresses limited to known hosts and loopback.
- OAuth authorization endpoint with an administrator consent screen, PKCE (S256) and single-use codes.
- OAuth token and revocation endpoints: access tokens (1 hour), single-use rotating refresh tokens (30 days) with reuse detection, revocation when OAuth or the plugin is switched off or the account is deleted.
- Administration of OAuth authorizations (list, revoke, discovery check), a real-HTTP OAuth end-to-end check in CI and documentation.

### Changed
- `finding_key` is now unique per affected item. Long paths used to be cut to 80 characters, so findings of different files shared a key. A name that has to be cut or changed to fit a key (a path with `/`, upper case, other characters, more than 80 characters) now ends with `--` and a hash of the original, and the `id` of cron and large-autoloaded-option findings follows the same rule. **These keys differ from the previous ones**, so anything that matches findings by key (tickets, ignore lists) sees them as new once.

### Fixed
- The plugin and theme inventory no longer fails on a site with a drop-in such as `advanced-cache.php`.
- OAuth: presenting a used authorization code again revokes the tokens it produced; an authorization ends 90 days after consent; revocation holds against a refresh that was in flight; `grant_type` is compared strictly; a 401 for a presented token carries `error="invalid_token"`; the consent page warns that the client name is unverified; discovery lists `authorization_response_iss_parameter_supported` and the revocation authentication method.
- Client address behind a reverse proxy: new **Trusted proxies** setting; an IPv6 client is rate limited per /64; uninstall also removes authorization codes, revocation markers and rate limit counters.
- OAuth: a Bearer token is recognised only on the MCP route itself, after the kill switch and IP allowlist, and only for accounts that still hold the audit reader role; a role change revokes the account's tokens.
- OAuth: clients that never obtained a token expire after a day and free their place; redirect addresses ending in `?` or `#` are refused; the consent page no longer sets `form-action`, which could block the redirect back to the client.
- Plugin integrity no longer reports existing files of large plugins as missing: up to 20 000 files per item are listed (was 3 000), expected files beyond that are still verified on disk and a truncated listing is reported as a finding. Official files that cannot be checked are reported too, and the file list of an item is capped at 100 entries so that a large result is not dropped for its size; when a response must be cut, the most severe findings and files are kept.
- `suspicious-files` missed PHP code hidden inside an image in uploads; images there are now searched for a PHP opening tag (`php-in-image`, critical).
- The rate limit counted one request several times (WordPress re-runs a route's permission check to build the `Allow` header), so a client was blocked after a quarter (MCP) or a sixth (REST) of the configured number; a denial is also logged once.
- Fewer false alarms in `suspicious-files`: library class names with digits are no longer random names (some generated names with letter runs are no longer reported either), an `index.php` in uploads is skipped only when it provably does nothing (before, any such file up to 60 bytes), tool settings files of themes and plugins are information only, and `system` counts as shell execution only when called as a function with an argument that looks like code.
- The release package no longer contains `AGENTS.md`; translations are left to WordPress, which finds them through the `Domain Path` header.
