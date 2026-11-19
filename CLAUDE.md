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
