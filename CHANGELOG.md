# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- Project skeleton.
- Seven read-only audit abilities, a dedicated MCP server, administration page with kill switch and request log.
- Release workflow: ZIP, SHA-256 checksums and a tree hash for self-checks.
- OAuth access tokens for remote AI connectors (off by default): hashed token storage and Bearer authentication on the MCP endpoint only.
- OAuth discovery documents, client registration (RFC 7591) and the 401 challenge, off by default; redirect addresses limited to known hosts and loopback.
- OAuth authorization endpoint with an administrator consent screen, PKCE (S256) and single-use codes.
- OAuth token and revocation endpoints: access tokens (1 hour), single-use rotating refresh tokens (30 days) with reuse detection, revocation when OAuth or the plugin is switched off or the account is deleted.
- Administration of OAuth authorizations (list, revoke, discovery check), a real-HTTP OAuth end-to-end check in CI and documentation.

### Fixed
- OAuth: a Bearer token is recognised only on the MCP route itself, after the kill switch and IP allowlist, and only for accounts that still hold the audit reader role; a role change revokes the account's tokens.
- OAuth: clients that never obtained a token expire after a day and free their place; redirect addresses ending in `?` or `#` are refused; the consent page no longer sets `form-action`, which could block the redirect back to the client.
