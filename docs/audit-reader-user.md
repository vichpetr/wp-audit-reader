# Audit Reader user

The plugin creates the `audit_reader` role on activation. It holds one capability, `audit_reader_read`, and nothing else: no `read`, no `edit_*`, no `upload_files`, no `list_users`. The plugin never creates users; an administrator does.

The account cannot sign in to the administration or through the login form or XML-RPC. It authenticates only with an Application Password over the REST API.

Administrators do not see audit data. Grant `audit_reader_read` to a user explicitly if needed. On multisite, super administrators pass every capability check by WordPress design.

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
