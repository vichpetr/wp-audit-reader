# WP Audit Reader

WordPress plugin that exposes a **read-only** MCP server so an AI agent can audit a site (versions, plugins, file integrity, content, users, configuration) without any ability to change it.

Status: early development. Private repository, not published on WordPress.org.

## Development

Requires Docker, Node and Composer.

```bash
composer install
npx wp-env start
composer check
```

See `CLAUDE.md` for principles and workflow.

## License

GPL-2.0-or-later.
