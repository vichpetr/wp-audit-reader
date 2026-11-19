# WP Audit Reader

WordPress plugin that exposes a **read-only** MCP server so an AI agent can audit a site (versions, plugins, file integrity, content, users, configuration) without any ability to change it.

Status: early development. Private repository, not published on WordPress.org.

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
| `composer test:integration` | PHPUnit integration suite inside wp-env (needs `wp-env start`) |
| `composer check` | lint + stan + test |

See `CLAUDE.md` for principles and workflow.

## License

GPL-2.0-or-later.
