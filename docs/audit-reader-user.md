# Audit Reader user

The plugin creates the `audit_reader` role on activation. It holds one capability, `audit_reader_read`, and nothing else: no `read`, no `edit_*`, no `upload_files`, no `list_users`. The plugin never creates users; an administrator does.

The account cannot sign in to the administration or through the login form or XML-RPC. It authenticates only with an Application Password over the REST API.

Administrators do not see audit data. Grant `audit_reader_read` to a user explicitly if needed. On multisite, super administrators pass every capability check by WordPress design.

## Access rules

Every request passes one guard, in this order: kill switch (off by default until an administrator enables access), HTTPS (plain HTTP only when `WP_ENVIRONMENT_TYPE` is `local`), optional IP allowlist, rate limit per address, authentication (401), Application Password only (cookie sessions are refused), the `audit_reader_read` capability (403) and a rate limit per user (429, default 60 requests per minute).

The client address is `REMOTE_ADDR`; `X-Forwarded-For` is ignored because it can be forged. Behind a reverse proxy or CDN, list the proxy's addresses under **Trusted proxies** in the settings: only for a connection from one of them is the header read, from the right, and the first address that is not a trusted proxy is the client. Without that setting every visitor shares the proxy's address, and so its rate limit. An IPv6 client is counted per /64 prefix.

The rate limiter keeps short-lived counters in transients owned by the plugin; this is the only data besides the settings that the plugin writes.

## Create the user with WP-CLI

```bash
wp user create audit-agent audit-agent@example.invalid --role=audit_reader --user_pass="$(openssl rand -base64 32)"
wp user application-password create audit-agent audit-reader --porcelain
```

The second command prints the Application Password once. Store it as the `WP_AUDIT_<site>` environment variable of the audit task, never in the repository or in Notion.

## Create the user in the administration

1. Users → Add New User, role **Audit Reader**, a long random password nobody needs to remember.
2. Open the user → Application Passwords → name it `audit-reader` → Add New Application Password.
3. Copy the password shown once.

Revoke access at any time by deleting the Application Password on the same screen.
