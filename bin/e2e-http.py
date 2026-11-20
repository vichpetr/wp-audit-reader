#!/usr/bin/env python3
"""End-to-end check over real HTTP, as an MCP client would use the plugin.

Usage: bin/e2e-http.py <user> <application-password> [base-url]

Initializes an MCP session, checks that exactly the expected tools are listed and read-only, then calls every tool
(following next_cursor to the end) and fails on any HTTP or tool error. Critical findings are printed, not failed on:
a development installation may legitimately differ from WordPress.org checksums.
"""
import base64
import json
import sys
import time
import urllib.error
import urllib.request

EXPECTED = {
    'wp-audit-reader-self-check',
    'wp-audit-reader-environment',
    'wp-audit-reader-plugins-themes',
    'wp-audit-reader-core-integrity',
    'wp-audit-reader-plugin-integrity',
    'wp-audit-reader-suspicious-files',
    'wp-audit-reader-content-scan',
    'wp-audit-reader-users-access',
    'wp-audit-reader-configuration',
    'wp-audit-reader-cron',
    'wp-audit-reader-database',
    'wp-audit-reader-debug-log',
}
BATCHED = ('core-integrity', 'suspicious-files', 'content-scan', 'users-access')

user, password = sys.argv[1], sys.argv[2]
base = sys.argv[3] if len(sys.argv) > 3 else 'http://localhost:8888'
url = base + '/wp-json/audit-reader/mcp'
auth = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()
failures = []


def call(method, params, session=None, rid=1):
    headers = {'Content-Type': 'application/json', 'Authorization': auth}
    if session:
        headers['Mcp-Session-Id'] = session
        headers['MCP-Protocol-Version'] = '2025-06-18'
    body = json.dumps({'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=180) as response:
            return response.status, dict(response.headers), json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), json.loads(error.read() or b'{}')


status, headers, body = call('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}})
if status != 200:
    sys.exit(f'initialize failed: {status} {json.dumps(body)[:200]}')
session = {key.lower(): value for key, value in headers.items()}['mcp-session-id']

status, _, listing = call('tools/list', {}, session, 2)
tools = listing['result']['tools']
names = {tool['name'] for tool in tools}
if names != EXPECTED:
    failures.append(f'tool list differs: extra={sorted(names - EXPECTED)} missing={sorted(EXPECTED - names)}')
for tool in tools:
    hints = tool.get('annotations', {})
    if not hints.get('readOnlyHint') or hints.get('destructiveHint'):
        failures.append(f"{tool['name']} is not annotated read-only")

counts = {'info': 0, 'warn': 0, 'critical': 0}
critical = []
for index, name in enumerate(sorted(names)):
    short = name.replace('wp-audit-reader-', '')
    cursor, calls, started = None, 0, time.time()
    while calls < 300:
        arguments = {'batch': 200} if short in BATCHED else {}
        if cursor:
            arguments['cursor'] = cursor
        status, _, response = call('tools/call', {'name': name, 'arguments': arguments}, session, 10 + index * 1000 + calls)
        result = response.get('result')
        if status != 200 or result is None:
            failures.append(f'{name}: HTTP {status} {json.dumps(response)[:200]}')
            break
        text = result['content'][0]['text'] if result.get('content') else ''
        payload = result.get('structuredContent') or (json.loads(text) if text.lstrip().startswith('{') else None)
        if result.get('isError') or payload is None:
            failures.append(f'{name}: tool error: {text[:200]}')
            break
        if payload.get('schema_version') != '1.0' or 'findings' not in payload:
            failures.append(f'{name}: response is not an envelope')
            break
        for finding in payload['findings']:
            counts[finding['severity_hint']] += 1
            if finding['severity_hint'] == 'critical':
                critical.append(finding['finding_key'])
        calls += 1
        cursor = payload.get('next_cursor')
        if not cursor:
            break
    print(f'{name}: {calls} call(s), {time.time() - started:.1f}s')

print('findings:', counts)
if critical:
    print('critical findings (informational):', critical[:10])
if failures:
    print('\nFAILURES:')
    print('\n'.join(failures))
    sys.exit(1)
print('End-to-end OK')
