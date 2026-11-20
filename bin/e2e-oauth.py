#!/usr/bin/env python3
"""End-to-end OAuth check over real HTTP, the way an AI connector such as ChatGPT uses the plugin.

Usage: bin/e2e-oauth.py <admin-user> <admin-password> <audit-reader-login> [base-url]

Discovers the server, registers a client, lets an administrator approve it on the consent screen, exchanges the code
with PKCE, calls the MCP endpoint with the access token, rotates the refresh token and checks that replaying it
revokes the authorization. Fails on the first unexpected answer.
"""
import base64
import hashlib
import http.cookiejar
import json
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

admin_user, admin_password, reader = sys.argv[1], sys.argv[2], sys.argv[3]
base = (sys.argv[4] if len(sys.argv) > 4 else 'http://localhost:8888').rstrip('/')
REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect'
MCP = base + '/wp-json/audit-reader/mcp'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar))
anonymous = urllib.request.build_opener(NoRedirect)


def fetch(url, data=None, headers=None, client=anonymous, form=False):
    headers = dict(headers or {})
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        else:
            body = json.dumps(data).encode()
            headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(url, body, headers)
    try:
        with client.open(request, timeout=60) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def expect(condition, message):
    if not condition:
        sys.exit('FAILED: ' + message)
    print('ok:', message)


def mcp(method, params, token, session=None, rid=1):
    headers = {'Authorization': 'Bearer ' + token}
    if session:
        headers['Mcp-Session-Id'] = session
        headers['MCP-Protocol-Version'] = '2025-06-18'
    status, response_headers, body = fetch(MCP, {'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params}, headers)
    return status, {k.lower(): v for k, v in response_headers.items()}, json.loads(body or b'{}')


# 1. Discovery, served from the site root.
status, _, body = fetch(base + '/.well-known/oauth-authorization-server')
expect(status == 200, 'authorization server metadata is served at /.well-known')
meta = json.loads(body)
expect(meta['code_challenge_methods_supported'] == ['S256'], 'only S256 is offered')
status, _, body = fetch(base + '/.well-known/oauth-protected-resource')
expect(status == 200 and json.loads(body)['resource'] == MCP, 'protected resource metadata names the MCP endpoint')

# 2. An unauthenticated call is challenged with a pointer to the metadata.
status, headers, _ = mcp('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}}, 'wpar_at_' + 'A' * 43)
expect(status == 401, 'an unknown access token is refused with 401')
expect('resource_metadata=' in headers.get('www-authenticate', ''), '401 carries WWW-Authenticate with resource_metadata')

# 3. Dynamic client registration.
status, _, body = fetch(meta['registration_endpoint'], {'client_name': 'E2E', 'redirect_uris': [REDIRECT]})
expect(status == 201, 'client registration succeeds')
client_id = json.loads(body)['client_id']
status, _, _ = fetch(meta['registration_endpoint'], {'client_name': 'Evil', 'redirect_uris': ['https://evil.example/cb']})
expect(status == 400, 'a foreign redirect address cannot be registered')

# 4. The administrator signs in and opens the consent screen.
fetch(base + '/wp-login.php', {'log': admin_user, 'pwd': admin_password, 'wp-submit': 'Log In', 'testcookie': '1'}, {'Cookie': 'wordpress_test_cookie=WP%20Cookie%20check'}, client=opener, form=True)
expect(any(c.name.startswith('wordpress_logged_in') for c in jar), 'administrator is signed in')

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
state = secrets.token_urlsafe(8)
query = {'client_id': client_id, 'redirect_uri': REDIRECT, 'response_type': 'code', 'code_challenge': challenge,
         'code_challenge_method': 'S256', 'state': state, 'resource': MCP}
authorize = meta['authorization_endpoint'] + '&' + urllib.parse.urlencode(query)

status, headers, page = fetch(authorize, client=opener)
page = page.decode()
expect(status == 200 and 'name="_wpnonce"' in page, 'consent screen is shown to the administrator')
expect({k.lower(): v for k, v in headers.items()}.get('x-frame-options') == 'DENY', 'consent screen cannot be framed')

status, headers, _ = fetch(meta['authorization_endpoint'] + '&' + urllib.parse.urlencode(dict(query, redirect_uri='https://chatgpt.com/other')), client=opener)
expect(status == 400, 'an unregistered redirect address is refused on the page, not followed')
status, headers, _ = fetch(meta['authorization_endpoint'] + '&' + urllib.parse.urlencode(dict(query, code_challenge_method='plain')), client=opener)
location = {k.lower(): v for k, v in headers.items()}.get('location', '')
expect(status == 302 and location.startswith(REDIRECT) and 'error=invalid_request' in location, 'plain PKCE is refused with an error sent to the client')

status, _, _ = fetch(authorize)
expect(status in (302, 301), 'an anonymous visitor is sent to the login form')

# 5. Approve as the audit reader account.
fields = dict(re.findall(r'<input type="hidden"[^>]*? name="([^"]+)" value="([^"]*)"', page))
fields = {k: urllib.parse.unquote(v).replace('&amp;', '&') for k, v in fields.items()}
options = re.findall(r'<option value="(\d+)">([^<]*)</option>', page)
user_id = next((value for value, login in options if login == reader), None)
expect(user_id is not None, 'the audit reader account is offered on the consent screen')
fields.update({'user_id': user_id, 'decision': 'allow'})

status, headers, _ = fetch(base + '/wp-admin/admin-post.php', fields, client=opener, form=True)
location = {k.lower(): v for k, v in headers.items()}['location']
parsed = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
expect(status == 302 and location.startswith(REDIRECT + '?') and parsed['state'] == [state], 'approval redirects to the registered address with the state')
code = parsed['code'][0]

# 6. Token exchange.
exchange = {'grant_type': 'authorization_code', 'client_id': client_id, 'code': code, 'redirect_uri': REDIRECT, 'code_verifier': 'x' * 43}
status, _, body = fetch(meta['token_endpoint'], exchange, form=True)
expect(status == 400 and json.loads(body)['error'] == 'invalid_grant', 'a wrong verifier is refused')
status, _, body = fetch(meta['token_endpoint'], dict(exchange, code_verifier=verifier), form=True)
expect(status == 400, 'the code was spent by the failed attempt')

# A fresh authorization for the real exchange.
status, headers, page = fetch(authorize, client=opener)
fields = dict(re.findall(r'<input type="hidden"[^>]*? name="([^"]+)" value="([^"]*)"', page.decode()))
fields = {k: urllib.parse.unquote(v).replace('&amp;', '&') for k, v in fields.items()}
fields.update({'user_id': user_id, 'decision': 'allow'})
status, headers, _ = fetch(base + '/wp-admin/admin-post.php', fields, client=opener, form=True)
code = urllib.parse.parse_qs(urllib.parse.urlparse({k.lower(): v for k, v in headers.items()}['location']).query)['code'][0]

status, _, body = fetch(meta['token_endpoint'], dict(exchange, code=code, code_verifier=verifier), form=True)
expect(status == 200, 'the code is exchanged with the right verifier')
tokens = json.loads(body)
expect(tokens['token_type'] == 'Bearer' and tokens['expires_in'] == 3600, 'a bearer token valid for one hour is issued')

# 7. The access token opens the MCP endpoint.
status, headers, body = mcp('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}}, tokens['access_token'])
expect(status == 200, 'MCP initialize works with the access token')
session = headers['mcp-session-id']
status, _, body = mcp('tools/list', {}, tokens['access_token'], session, 2)
names = {tool['name'] for tool in body['result']['tools']}
expect('wp-audit-reader-self-check' in names and all(t.get('annotations', {}).get('readOnlyHint') for t in body['result']['tools']), 'the read-only tools are listed')
status, _, body = mcp('tools/call', {'name': 'wp-audit-reader-self-check', 'arguments': {}}, tokens['access_token'], session, 3)
expect(status == 200 and body['result'].get('isError') is not True, 'a tool call succeeds')

# 8. Rotation and reuse detection.
refresh = {'grant_type': 'refresh_token', 'client_id': client_id, 'refresh_token': tokens['refresh_token']}
status, _, body = fetch(meta['token_endpoint'], refresh, form=True)
expect(status == 200, 'the refresh token is exchanged once')
rotated = json.loads(body)
status, _, _ = mcp('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}}, rotated['access_token'])
expect(status == 200, 'the rotated access token works')
status, _, body = fetch(meta['token_endpoint'], refresh, form=True)
expect(status == 400 and json.loads(body)['error'] == 'invalid_grant', 'replaying the used refresh token is refused')
status, _, _ = mcp('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'e2e', 'version': '1'}}, rotated['access_token'])
expect(status == 401, 'the replay revoked the whole authorization')

# 9. Access tokens are useless anywhere but the MCP endpoint.
status, _, _ = fetch(base + '/wp-json/wp/v2/users/me', headers={'Authorization': 'Bearer ' + tokens['access_token']})
expect(status in (401, 403), 'an access token does not authenticate other REST routes')

print('OAuth end-to-end OK')
