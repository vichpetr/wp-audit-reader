# WP Audit Reader

WordPress plugin that exposes a **read-only** MCP server so an AI agent can audit a site (versions, plugins, file integrity, content, users, configuration) without any ability to change it.

Private repository; not published on WordPress.org. Install only from the ZIP of a GitHub Release, never from a branch.

## What it does

One user with one capability (`audit_reader_read`), one MCP endpoint (`/wp-json/audit-reader/mcp`), twelve read-only tools:

| Tool | Purpose |
|------|---------|
| `self-check` | plugin version, tree hash of its files, role, abilities (call first) |
| `environment` | versions, PHP directives, security constants, pending core updates |
| `plugins-themes` | inventory of plugins, mu-plugins, drop-ins, themes; WordPress.org status, known vulnerabilities with a WPScan key |
| `core-integrity` | core files against official checksums |
| `plugin-integrity` | plugins against WordPress.org checksums |
| `suspicious-files` | PHP in uploads (also inside images), double extensions, code patterns, recent changes |
| `content-scan` | injected links, embeds, hidden spam in content |
| `users-access` | users, roles, sessions, access risks |
| `configuration` | .htaccess, robots.txt, permissions, leftovers, REST, Site Health |
| `cron` | WP-Cron events: orphaned hooks, very short intervals, overdue events (no arguments) |
| `database` | table sizes, foreign tables, revisions, transients, autoload size (names and sizes only) |
| `debug-log` | existence, size and last lines of `debug.log`, redacted |

Every output is a JSON envelope with findings (`finding_key`, `severity_hint`) and passes through one `Redactor`. A `finding_key` stays the same between runs; where a path or name has to be cut or changed to fit it, it ends with `--` and a short hash of the original. See [docs/threat-model.md](docs/threat-model.md) and [docs/data-read.md](docs/data-read.md) for what is read and what never is.

### Optional REST routes

For scripts and CI that do not speak MCP, **Tools → Audit Reader → Also offer the tools as read-only REST routes** adds one `GET /wp-json/audit-reader/v1/<tool>` per tool (off by default). They use the same services, access checks, rate limits, redaction and request log, accept Application Passwords only (not OAuth tokens) and answer every other method with `405`. Query parameters follow each tool's input (`cursor`, `batch`, `limit`, `lines`).

## Install

1. Install and activate the **MCP Adapter** plugin (a release ZIP from https://github.com/WordPress/mcp-adapter) on WordPress 6.9 or newer.
2. Upload the `wp-audit-reader-<version>.zip` of a GitHub Release (Plugins → Add New → Upload) and activate it. Compare the SHA-256 with the `.zip.sha256` of the release.
3. Tools → Audit Reader → **Enable access** (it is off by default).
4. Create the audit user and an Application Password, see [docs/audit-reader-user.md](docs/audit-reader-user.md).
5. Connect a client, see [docs/connecting.md](docs/connecting.md).

### Updates from GitHub (GitHub build only)

The GitHub build can offer newer releases in the WordPress update list: **Tools → Audit Reader → Offer updates from GitHub Releases** (off by default; on multisite the plugin must be network activated and the main site's setting applies to the whole network). Nothing installs automatically. A release is offered only when the Ed25519 signature of its `release.json` verifies against a key built into the plugin; before installing, the signature is checked again and the SHA-256 of the ZIP is compared with that manifest. Any mismatch aborts the update. The wordpress.org build leaves this out and updates through WordPress.org.

A Czech one-page guide for the site administrator: [docs/navod-pro-spravce.md](docs/navod-pro-spravce.md).

## Revoke access

Delete the Application Password, or press **Disable access** on the Audit Reader page (takes effect at once), or deactivate the plugin. Deleting the plugin removes its settings, log and role.

## Development

Requires Docker, Node and Composer.

```bash
composer install
npx @wordpress/env@12.2.0 start
composer check
```

| Command | Purpose |
|---------|---------|
| `npx @wordpress/env@12.2.0 start` / `stop` | Local WordPress (http://localhost:8888) with the plugin and MCP Adapter, PHP 8.2 |
| `composer lint` | PHPCS (WordPress Coding Standards) |
| `composer stan` | PHPStan level 8 |
| `composer test` | PHPUnit unit suite |
| `composer test:integration` | PHPUnit integration suite inside wp-env (needs `start`) |
| `composer check` | lint + stan + test |
| `bin/build-release.sh` | build the release ZIP and checksums into `dist/` |
| `php bin/generate-signing-key.php` | new release signing key pair (secret into the `RELEASE_SIGNING_KEY` Actions secret, public into `Updater\Verifier::PUBLIC_KEY`) |

See `CLAUDE.md` for principles and workflow. Releases: tag `vX.Y.Z` on `main` after updating the plugin header, `WPAR_VERSION` and `CHANGELOG.md`.

## License

GPL-2.0-or-later.
