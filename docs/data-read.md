# Data read and its redaction

Everything below passes through the `Redactor` before it is returned. "Never" means no code path returns it.

| Tool | Reads | Returned | Never returned |
|------|-------|----------|----------------|
| self-check | plugin files, role, abilities, settings timestamp | version, SHA-256 of each plugin file, tree hash, role state, user count | settings values other than `enabled` |
| environment | WordPress, PHP and database versions, selected `ini` values, six constants | versions, directives, constants as true/false, update state | contents of `wp-config.php`, any constant value |
| plugins-themes | installed plugins and themes, update transients, WordPress.org API, WPScan API when a key is set | name, slug, version, author, URL, modification time, directory data, known vulnerability id, title and fixed version | files, the WPScan key |
| core-integrity | core files (hash only), WordPress.org checksums | paths and status (modified, missing, extra) | file contents |
| plugin-integrity | plugin files (hash only), WordPress.org checksums | paths, status, SHA-256 of PHP files of unverifiable items (max 200 each) | file contents |
| suspicious-files | `wp-content` and root files (metadata), PHP files line by line for patterns, images in uploads for a PHP opening tag, a small `index.php` in uploads to tell whether it does anything | path, size, time, permissions, flags, line number and pattern name | any line of code |
| content-scan | posts, excerpts, comments, `widget_*` and `theme_mods_*` options, custom fields | type, id, status, modified time, author id, rule, domain, 160-character excerpt | full content |
| users-access | users, roles, `session_tokens` (count only), Application Passwords (count and dates), last-login meta | id, login, roles, registration, last login, session count, e-mail only if enabled | password hashes, tokens, Application Password values |
| configuration | `.htaccess` and `robots.txt` (first 4 KB), permissions, root listing, REST routes, selected Site Health tests, registered scripts | the two files redacted, permission numbers, leftovers, namespaces, test labels | `wp-config.php` content |
| cron | scheduled events from `cron` option, whether a callback is registered | hook name, next run, schedule, interval, number of arguments, source (core, registered, none) | event arguments |
| database | `information_schema` table statistics, counts of revisions and transients, autoloaded option names and lengths | sizes, table names, counts, the ten largest autoloaded option names with their size | option values, row content |
| debug-log | the last 64 KB of `debug.log` (or the file named by `WP_DEBUG_LOG`) inside the WordPress tree | up to 200 redacted lines of at most 300 characters, size, modification time | anything outside the WordPress tree, unredacted lines |

## Redaction

Masked wherever they appear: password hashes (phpass, bcrypt, `$wp$`, argon2, crypt), `define()` of key, salt, secret, password and token constants, provider tokens (`sk-`, `ghp_`, `AKIA`, `xox`, `AIza`, JWT, private keys), `Authorization` and bearer values, cookies, URL parameters such as `key=` and `token=`, `key=value` pairs for secret-like names, Application Passwords, values of secret constants known to the running site (6 characters or longer), values under keys such as `password`, `secret`, `token`, and extra patterns from the settings. Absolute paths become relative to the WordPress root. Input that cannot be processed is masked entirely.

## Written by the plugin

Its settings, a request log (time, ability, result, duration; no data, user or address; 200 entries, 30 days), short-lived rate limit counters, caches of WordPress.org answers, the audit role. Uninstalling removes settings, log and role.
