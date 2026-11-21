# WP Audit Reader

Read-only MCP audit plugin for WordPress. Spec and task list: https://app.notion.com/p/41df37478df8815ba03fcc14e0ca2280

## Principles

- **Zero write.** No capability, endpoint or code path may change site data. The only write is the plugin settings, saved by an administrator.
- Every output passes through `Redactor`; file reads go through `SafeFs`.
- No runtime dependencies beyond the Abilities API and the MCP Adapter.

## Commands

- `npx @wordpress/env@12.2.0 start` — local WordPress with the plugin mounted
- `composer lint` — PHPCS (WordPress Coding Standards)
- `composer stan` — PHPStan level 8
- `composer test` — PHPUnit
- `composer check` — lint + stan + test

## Workflow

One change = one branch = one PR. No merge without green CI. Commits: `[WPAR-<n>] <summary>`.

## Project profile
- Tasks: Notion database "Implementační úkoly WP Audit Reader", ID prefix `WPAR-`
- Stack: PHP >= 7.4, WordPress >= 6.9 (Abilities API, MCP Adapter), PHPUnit, PHPCS (WPCS), PHPStan level 8
- Database: WordPress options and transients only; no custom tables, no migrations
- Hosting / deploy: no hosting; the plugin is installed on sites from a GitHub Release ZIP (`release.yml` on a `v*` tag from `main`); wordpress.org distribution planned (WPAR-32 decided C)
- AI provider(s): none (the plugin serves MCP to external clients); optional WPScan API for vulnerability data
- Checks: `composer lint && composer stan && composer test` / `composer check`, `composer test:integration` and `bin/e2e-http.py`, `bin/e2e-oauth.py` (all run in CI)
- Must change together: `CHANGELOG.md`, `README.md` tool table, `docs/data-read.md`, `docs/threat-model.md`, `schemas/data/*.schema.json`, plugin header version and `WPAR_VERSION` on release
- Auto-merge: off (default branch protection is not set up yet, WPAR-2)
