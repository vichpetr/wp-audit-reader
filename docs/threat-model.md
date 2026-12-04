# Threat model

## Goal and non-goals

The plugin lets an agent read the state of a WordPress site. It never changes the site, installs or runs foreign code, reads server access logs or shows secrets.

## What an attacker could want

| Threat | Control |
|--------|---------|
| Use the plugin to change the site | No write capability, ability or route exists; abilities are annotated read-only; tests snapshot all tables and files around every ability call |
| Use the audit account for anything else | Role with one capability; the account cannot log in to the administration or the login form; REST access is confined to `/audit-reader/`; only Application Passwords (never cookies) are accepted |
| Steal secrets through the output | Single `Redactor` over every output (hashes, salts, DB credentials, tokens, keys, cookies, URL parameters); `wp-config.php` is never returned; a corpus of known secrets is checked against every ability in CI |
| Read files outside the site | `SafeFs` is the only filesystem layer: real path must stay inside the root, no `..`, no null bytes, no symlinks out; size and time limits; code is never returned, only path, line and pattern name |
| Use the optional REST routes to write or to bypass the checks | Off by default; one `GET` route per service under `audit-reader/v1`, every other method answers 405 before authentication; the same guard, rate limit, redaction and log as MCP; Application Password only; a test asserts the exact route list |
| Abuse by a stolen password | HTTPS only, optional IP allowlist, rate limit per address and user, kill switch off by default, request log, one-click revocation |
| Get a token by abusing OAuth (optional, off by default) | Only an administrator on the WordPress consent screen can approve, with a nonce and a page that cannot be framed; PKCE S256 is required; the redirect address must equal a registered one, and registrations are limited to known hosts and loopback; codes last 60 seconds and work once; refresh tokens rotate, reuse of a refresh token or of an authorization code revokes the authorization, and an authorization ends 90 days after consent; only hashes are stored; tokens work on the MCP endpoint only; everything is revoked when OAuth is switched off |
| Tamper with the plugin | `self-check` reports a tree hash of the plugin files; the agent compares it with the value published with the GitHub Release |
| Poisoned content (prompt injection) | Content is analysed as text; output carries 160-character excerpts at most and structured fields; treat excerpts as untrusted data |

## What the plugin reads

See [data-read.md](data-read.md).

## When the site is compromised

PHP running on a compromised site can bypass or lie to this plugin. Results from such a site are not trustworthy and must be confirmed from the hosting side. Do not install the plugin on a site that is known to be compromised until it has been cleaned. A mismatching `self-check` tree hash means: stop, treat every result as untrusted, and open a critical ticket.

## Known limits

- Detection is pattern based; a clever attacker avoids the patterns.
- The client address is `REMOTE_ADDR`, or the address from `X-Forwarded-For` when the connection comes from a configured trusted proxy. The rate limiter is best effort: counters are not atomic, so concurrent bursts may be undercounted.
- The rate limiter, the request log and, when OAuth is on, the OAuth clients, codes and token hashes are the only things the plugin writes besides its settings (own transients and options, no site data).
- The OAuth endpoints (registration, token) are reachable without signing in; they are rate limited per address and answer every refusal the same way.
- The MCP Adapter keeps session records for the connected user.
- WordPress core allows anonymous listing of authors at `/wp/v2/users`; `users-access` reports it.

## Outbound requests

The plugin contacts WordPress.org for directory data and checksums. With a WPScan API key set (the `WPAR_WPSCAN_API_KEY` constant, or the settings page; the constant wins) it also asks `wpscan.com` about each plugin and theme. Only the slug and installed version are sent, with a fixed user agent that does not carry the site address; no URL of the site, no user and no content leave the server. Answers are cached for 12 hours, a request times out after 5 seconds, and any failure (limit, error, bad answer) pauses all queries for an hour and shows as "cannot verify", never as an error. Without a key nothing is sent. The key is never printed in any output or in the settings form.

The GitHub build can also ask `api.github.com` for the latest release (cached 12 hours; a failure is cached for an hour) once an administrator switches on **Offer updates from GitHub Releases**; the request carries no data about the site. Update packages come only from fixed `github.com/vichpetr/wp-audit-reader/releases/download/v<version>/` addresses. A release is offered only when its signed manifest verifies, and an update is installed only after the Ed25519 signature of `release.json` verifies against the public key built into the plugin and the downloaded ZIP matches the SHA-256 in that signed manifest; with no key built in, no signature support in PHP, or any mismatch, the update is refused. A file handed over by another download filter has to match the same manifest. On multisite the updater works only when the plugin is network activated, so that the verifier runs wherever an update can start. WordPress automatic updates are disabled for this plugin, and deactivating it withdraws the cached offer, because an inactive plugin could not verify the package. The signing key is a GitHub Actions secret, so whoever can change that secret or the release workflow can sign a release; protect both. The wordpress.org build omits the updater (`src/Updater`).

## Switching it off

1. Tools → Audit Reader → Disable access (immediate).
2. Delete the Application Password of the audit user, or the user.
3. Deactivate or delete the plugin.
