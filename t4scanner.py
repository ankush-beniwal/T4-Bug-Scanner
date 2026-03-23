#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║         T4 BUG BOUNTY AUTO SCANNER - Ankush H@ck             ║
║         Web & API Vulnerability Detection (Low/Info)         ║
║         For Authorized Penetration Testing Only              ║
╚══════════════════════════════════════════════════════════════╝
"""

import sys
import os
import json
import time
import argparse
import socket
import ssl
import urllib.parse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    print("[!] Install requests: pip3 install requests")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────
# COLORS
# ─────────────────────────────────────────────────────────────
class C:
    RED    = '\033[91m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    BLUE   = '\033[94m'
    PURPLE = '\033[95m'
    CYAN   = '\033[96m'
    WHITE  = '\033[97m'
    GRAY   = '\033[90m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'
    BG_RED = '\033[41m'

def red(s):    return f"{C.RED}{s}{C.RESET}"
def green(s):  return f"{C.GREEN}{s}{C.RESET}"
def yellow(s): return f"{C.YELLOW}{s}{C.RESET}"
def blue(s):   return f"{C.BLUE}{s}{C.RESET}"
def purple(s): return f"{C.PURPLE}{s}{C.RESET}"
def cyan(s):   return f"{C.CYAN}{s}{C.RESET}"
def gray(s):   return f"{C.GRAY}{s}{C.RESET}"
def bold(s):   return f"{C.BOLD}{s}{C.RESET}"
def found(s):  return f"{C.BG_RED}{C.WHITE} FOUND {C.RESET} {C.RED}{s}{C.RESET}"

BANNER = f"""
{C.RED}{C.BOLD}
 ████████╗██╗  ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
    ██╔══╝██║  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
    ██║   ███████║    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
    ██║   ╚════██║    ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
    ██║        ██║    ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
    ╚═╝        ╚═╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
{C.RESET}
{C.YELLOW}           Bug Bounty Auto Scanner — T4 Low/Info Vulnerabilities
{C.GRAY}           Web Testing + API Testing | For Authorized Use Only{C.RESET}
"""

# ─────────────────────────────────────────────────────────────
# SHARED HELPERS
# ─────────────────────────────────────────────────────────────
SESSION = requests.Session()
SESSION.headers.update({
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    'Accept': '*/*',
})
TIMEOUT = 10
findings = []
total_checks = 0
passed_checks = 0


def req(url, method='GET', headers=None, data=None, allow_redirects=False, timeout=TIMEOUT):
    try:
        h = {'User-Agent': SESSION.headers['User-Agent']}
        if headers:
            h.update(headers)
        r = SESSION.request(
            method, url, headers=h, data=data,
            allow_redirects=allow_redirects,
            timeout=timeout, verify=False
        )
        return r
    except requests.exceptions.ConnectionError:
        return None
    except requests.exceptions.Timeout:
        return None
    except Exception:
        return None


def add_finding(category, title, severity, evidence, path, recommendation):
    findings.append({
        'category': category,
        'title': title,
        'severity': severity,
        'evidence': evidence,
        'path': path,
        'recommendation': recommendation,
        'time': datetime.now().strftime('%H:%M:%S')
    })


def sev_color(sev):
    return yellow(sev) if sev == 'LOW' else blue(sev)


def print_check(name, status, detail=''):
    global total_checks, passed_checks
    total_checks += 1
    if status == 'FOUND':
        print(f"  {red('●')} {name:<55} {red('[FOUND]')}")
        if detail:
            print(f"    {gray('↳')} {yellow(detail)}")
    elif status == 'SAFE':
        passed_checks += 1
        print(f"  {green('●')} {name:<55} {green('[SAFE]')}")
    elif status == 'SKIP':
        print(f"  {gray('●')} {name:<55} {gray('[SKIP]')}")
    elif status == 'ERROR':
        print(f"  {gray('●')} {name:<55} {gray('[ERROR]')}")
    elif status == 'INFO':
        print(f"  {blue('●')} {name:<55} {blue('[INFO]')} {gray(detail)}")


def section(title, icon=''):
    print(f"\n{C.BOLD}{C.CYAN}{'─'*64}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  {icon} {title}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}{'─'*64}{C.RESET}")


# ─────────────────────────────────────────────────────────────
# ██╗    ██╗███████╗██████╗      ███╗   ███╗ ██████╗ ██████╗ ███████╗
# ██║    ██║██╔════╝██╔══██╗     ████╗ ████║██╔═══██╗██╔══██╗██╔════╝
# ██║ █╗ ██║█████╗  ██████╔╝     ██╔████╔██║██║   ██║██║  ██║█████╗
# ██║███╗██║██╔══╝  ██╔══██╗     ██║╚██╔╝██║██║   ██║██║  ██║██╔══╝
# ╚███╔███╔╝███████╗██████╔╝     ██║ ╚═╝ ██║╚██████╔╝██████╔╝███████╗
#  ╚══╝╚══╝ ╚══════╝╚═════╝      ╚═╝     ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝
# ─────────────────────────────────────────────────────────────

def check_security_headers(base):
    section("Security Headers", "🛡")
    r = req(base)
    if not r:
        print_check("Security Headers (unreachable)", 'ERROR')
        return
    h = {k.lower(): v for k, v in r.headers.items()}

    checks = [
        ('x-frame-options',            'X-Frame-Options',             'LOW',  'Add: X-Frame-Options: DENY'),
        ('content-security-policy',    'Content-Security-Policy',      'LOW',  'Add CSP header to restrict script sources'),
        ('x-content-type-options',     'X-Content-Type-Options',       'INFO', 'Add: X-Content-Type-Options: nosniff'),
        ('strict-transport-security',  'Strict-Transport-Security',    'LOW',  'Add: Strict-Transport-Security: max-age=31536000'),
        ('referrer-policy',            'Referrer-Policy',              'INFO', 'Add: Referrer-Policy: no-referrer'),
        ('permissions-policy',         'Permissions-Policy',           'INFO', 'Add Permissions-Policy to restrict browser features'),
        ('x-xss-protection',           'X-XSS-Protection',            'INFO', 'Add: X-XSS-Protection: 1; mode=block'),
        ('cache-control',              'Cache-Control (sensitive pages)','INFO','Add: Cache-Control: no-store, no-cache'),
    ]

    for header, name, sev, rec in checks:
        if header not in h:
            print_check(f"Missing {name}", 'FOUND', f"Header not present in response")
            add_finding("Security Headers", f"Missing {name}", sev, f"Header '{header}' absent", base, rec)
        else:
            val = h[header]
            print_check(f"Missing {name}", 'SAFE', f"{val[:60]}")


def check_info_disclosure(base):
    section("Information Disclosure", "🔎")
    r = req(base)
    if not r:
        print_check("Info Disclosure (unreachable)", 'ERROR')
        return
    h = {k.lower(): v for k, v in r.headers.items()}

    # Server version
    if 'server' in h:
        val = h['server']
        import re
        if re.search(r'[\d.]+', val):
            print_check("Server Version Disclosure", 'FOUND', f"Server: {val}")
            add_finding("Info Disclosure", "Server Version Disclosure", "INFO", f"Server: {val}", base, "Remove version from Server header")
        else:
            print_check("Server Version Disclosure", 'SAFE', f"Server: {val}")
    else:
        print_check("Server Version Disclosure", 'SAFE', "Header absent")

    # X-Powered-By
    if 'x-powered-by' in h:
        val = h['x-powered-by']
        print_check("X-Powered-By Disclosure", 'FOUND', f"X-Powered-By: {val}")
        add_finding("Info Disclosure", "X-Powered-By Disclosure", "INFO", f"X-Powered-By: {val}", base, "Remove X-Powered-By header")
    else:
        print_check("X-Powered-By Disclosure", 'SAFE')

    # X-AspNet
    for hdr in ['x-aspnet-version', 'x-aspnetmvc-version']:
        if hdr in h:
            print_check(f"{hdr} Disclosure", 'FOUND', f"{hdr}: {h[hdr]}")
            add_finding("Info Disclosure", f"{hdr} Disclosure", "INFO", f"{hdr}: {h[hdr]}", base, f"Remove {hdr} from IIS config")
        else:
            print_check(f"{hdr} Disclosure", 'SAFE')

    # Error page stack trace
    for path in ['/nonexistent_t4scan_12345', '/error/undefined', '/test/stack']:
        er = req(base.rstrip('/') + path)
        if er and er.status_code in [404, 500]:
            body = er.text.lower()
            traces = ['exception', 'stack trace', 'traceback', 'at line', 'php fatal', 'sql syntax', '/var/www', 'c:\\inetpub']
            hit = next((t for t in traces if t in body), None)
            if hit:
                print_check("Stack Trace in Error Page", 'FOUND', f"Keyword '{hit}' in {er.status_code} response at {path}")
                add_finding("Info Disclosure", "Stack Trace / Debug Info in Error Page", "LOW",
                            f"Keyword '{hit}' found in {er.status_code} error page at {path}",
                            base + path, "Disable debug mode / custom error pages")
                break
    else:
        print_check("Stack Trace in Error Page", 'SAFE')

    # HTML comments
    r2 = req(base)
    if r2:
        import re
        comments = re.findall(r'<!--(.*?)-->', r2.text, re.DOTALL)
        sensitive = [c for c in comments if any(k in c.lower() for k in ['todo', 'fix', 'pass', 'key', 'secret', 'admin', 'debug', 'api'])]
        if sensitive:
            print_check("Sensitive HTML Comments", 'FOUND', f"{len(sensitive)} sensitive comment(s) found")
            add_finding("Info Disclosure", "Sensitive HTML Comments", "INFO",
                        f"Comments: {str(sensitive[:2])[:120]}", base, "Remove sensitive HTML comments from production")
        else:
            print_check("Sensitive HTML Comments", 'SAFE', f"{len(comments)} comments (none sensitive)")

    # Generator/CMS meta tags
    if r2:
        import re
        meta = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', r2.text, re.I)
        if meta:
            print_check("CMS/Generator Meta Disclosure", 'FOUND', f"generator: {meta[0]}")
            add_finding("Info Disclosure", "CMS/Generator Version Disclosure", "INFO",
                        f"<meta generator>: {meta[0]}", base, "Remove generator meta tag")
        else:
            print_check("CMS/Generator Meta Disclosure", 'SAFE')


def check_sensitive_files(base):
    section("Sensitive File Exposure", "📁")
    b = base.rstrip('/')
    files = [
        ('/.git/HEAD',               '.git Repository Exposed',          'LOW',  'Block .git directory in server config'),
        ('/.env',                    '.env File Accessible',              'LOW',  'Block .env access via server rules'),
        ('/.env.local',              '.env.local Accessible',             'LOW',  'Block all .env* files'),
        ('/.env.prod',               '.env.prod Accessible',              'LOW',  'Block all .env* files'),
        ('/.env.backup',             '.env.backup Accessible',            'LOW',  'Block all .env* files'),
        ('/robots.txt',              'robots.txt (check for hidden paths)','INFO', 'Review Disallow entries'),
        ('/.htaccess',               '.htaccess Accessible',              'LOW',  'Deny access to .htaccess'),
        ('/.htpasswd',               '.htpasswd Accessible',              'LOW',  'Deny access to .htpasswd'),
        ('/web.config',              'web.config Accessible',             'LOW',  'Deny access to web.config'),
        ('/phpinfo.php',             'phpinfo() Page',                    'LOW',  'Remove phpinfo files from production'),
        ('/info.php',                'info.php Page',                     'LOW',  'Remove info.php from production'),
        ('/test.php',                'test.php Accessible',               'INFO', 'Remove test files from production'),
        ('/.DS_Store',               '.DS_Store Exposed',                 'INFO', 'Block .DS_Store in server config'),
        ('/crossdomain.xml',         'crossdomain.xml Exposed',           'INFO', 'Review crossdomain policy'),
        ('/sitemap.xml',             'sitemap.xml (endpoint enumeration)','INFO', 'Review sitemap for sensitive paths'),
        ('/backup.zip',              'backup.zip Accessible',             'LOW',  'Remove backup archives from webroot'),
        ('/db.sql',                  'db.sql Accessible',                 'LOW',  'Never store DB dumps in webroot'),
        ('/database.sql',            'database.sql Accessible',           'LOW',  'Never store DB dumps in webroot'),
        ('/config.bak',              'config.bak Accessible',             'LOW',  'Remove backup config files'),
        ('/wp-config.php.bak',       'wp-config.php.bak Accessible',      'LOW',  'Remove backup config files'),
        ('/CHANGELOG.txt',           'CHANGELOG.txt (version info)',       'INFO', 'Remove changelog from production'),
        ('/README.md',               'README.md Accessible',              'INFO', 'Remove README from production'),
        ('/composer.json',           'composer.json (dependency info)',    'INFO', 'Block composer.json in server'),
        ('/package.json',            'package.json (dependency info)',     'INFO', 'Block package.json in server'),
        ('/.well-known/security.txt','security.txt Check',                'INFO', 'Good practice — note if present'),
    ]

    for path, name, sev, rec in files:
        r = req(b + path)
        if not r:
            print_check(name, 'ERROR')
            continue
        if r.status_code == 200:
            size = len(r.content)
            if path == '/.well-known/security.txt':
                print_check(name, 'INFO', f"Present ({size} bytes)")
                continue
            print_check(name, 'FOUND', f"HTTP 200 | {size} bytes at {path}")
            add_finding("Sensitive Files", name, sev,
                        f"HTTP 200 at {b+path} | size: {size} bytes", b + path, rec)
        elif r.status_code in [301, 302]:
            loc = r.headers.get('Location', '')
            print_check(name, 'SAFE', f"HTTP {r.status_code} → {loc[:60]}")
        elif r.status_code == 403:
            print_check(name, 'INFO', f"HTTP 403 (exists but access denied — worth noting)")
        else:
            print_check(name, 'SAFE', f"HTTP {r.status_code}")


def check_http_methods(base):
    section("HTTP Methods", "🔧")
    methods = ['TRACE', 'PUT', 'DELETE', 'PATCH', 'CONNECT']
    for method in methods:
        r = req(base, method=method)
        if not r:
            print_check(f"HTTP {method} Method", 'ERROR')
            continue
        if method == 'TRACE' and r.status_code == 200:
            print_check(f"HTTP TRACE Enabled", 'FOUND', f"HTTP 200 — XST attack possible")
            add_finding("HTTP Methods", "HTTP TRACE Method Enabled", "LOW",
                        f"TRACE returned HTTP 200", base, "Disable TRACE method in server config")
        elif method in ['PUT', 'DELETE'] and r.status_code not in [405, 501, 400, 404, 403]:
            print_check(f"HTTP {method} Allowed", 'FOUND', f"HTTP {r.status_code} — method accepted")
            add_finding("HTTP Methods", f"HTTP {method} Method Allowed", "LOW",
                        f"{method} returned {r.status_code}", base, f"Disable {method} if not required")
        else:
            print_check(f"HTTP {method} Method", 'SAFE', f"HTTP {r.status_code}")

    # OPTIONS — check Allow header
    r = req(base, method='OPTIONS')
    if r:
        allow = r.headers.get('Allow', r.headers.get('allow', ''))
        dangerous = [m for m in ['PUT', 'DELETE', 'TRACE', 'CONNECT'] if m in allow]
        if dangerous:
            print_check("OPTIONS — Dangerous Methods in Allow", 'FOUND', f"Allow: {allow}")
            add_finding("HTTP Methods", "OPTIONS Reveals Dangerous Methods", "INFO",
                        f"Allow header: {allow}", base, "Remove unnecessary methods from Allow header")
        else:
            print_check("OPTIONS — Allow Header", 'SAFE', f"Allow: {allow[:60]}" if allow else "No Allow header")


def check_cors(base):
    section("CORS Misconfiguration", "🌐")
    origins_to_test = [
        ('https://evil.com',               'Arbitrary Origin'),
        ('null',                            'Null Origin'),
        (base.rstrip('/') + '.attacker.com','Suffix Bypass'),
        ('https://attacker' + urllib.parse.urlparse(base).netloc, 'Prefix Bypass'),
    ]
    paths_to_test = ['/', '/api/', '/api/v1/', '/api/user', '/api/me', '/profile']

    for test_origin, label in origins_to_test:
        for path in paths_to_test:
            url = base.rstrip('/') + path
            r = req(url, headers={'Origin': test_origin})
            if not r:
                continue
            acao = r.headers.get('Access-Control-Allow-Origin', '')
            acac = r.headers.get('Access-Control-Allow-Credentials', '')
            if not acao:
                continue
            if acao == '*':
                detail = f"ACAO: * at {path}"
                cred_note = " + Credentials: true" if acac.lower() == 'true' else ""
                sev = 'LOW' if acac.lower() == 'true' else 'INFO'
                print_check(f"CORS Wildcard [{path}]", 'FOUND', detail + cred_note)
                add_finding("CORS", f"CORS Wildcard Origin ({path})", sev,
                            f"Access-Control-Allow-Origin: *{cred_note}", url,
                            "Restrict CORS to specific trusted origins")
                break
            elif acao == test_origin or acao == 'null':
                cred_note = f" | ACAC: {acac}" if acac else ""
                print_check(f"CORS Origin Reflected [{label}]", 'FOUND',
                            f"Origin '{test_origin[:40]}' reflected at {path}{cred_note}")
                add_finding("CORS", f"CORS Origin Reflection — {label}", "LOW",
                            f"ACAO: {acao}{cred_note}", url,
                            "Validate Origin against a whitelist before reflecting")
                break
        else:
            print_check(f"CORS [{label}]", 'SAFE')
            continue
        break


def check_cookies(base):
    section("Cookie Security Flags", "🍪")
    paths = [base, base.rstrip('/') + '/login', base.rstrip('/') + '/signin']
    all_cookies_raw = []

    for url in paths:
        r = req(url, allow_redirects=True)
        if r:
            for rr in r.history + [r]:
                sc = rr.headers.get('Set-Cookie', '')
                if sc:
                    all_cookies_raw.append((url, sc))

    if not all_cookies_raw:
        print_check("Cookie Check (no Set-Cookie found)", 'INFO', "No cookies set — may require login")
        return

    for url, cookie in all_cookies_raw:
        name = cookie.split('=')[0].strip()
        cl = cookie.lower()
        if 'httponly' not in cl:
            print_check(f"Cookie '{name}' Missing HttpOnly", 'FOUND', f"Cookie: {cookie[:80]}")
            add_finding("Cookies", f"Session Cookie Missing HttpOnly — {name}", "LOW",
                        f"Set-Cookie: {cookie[:120]}", url, "Add HttpOnly flag to all session cookies")
        else:
            print_check(f"Cookie '{name}' HttpOnly", 'SAFE')

        if 'secure' not in cl:
            print_check(f"Cookie '{name}' Missing Secure", 'FOUND', f"Cookie: {cookie[:80]}")
            add_finding("Cookies", f"Session Cookie Missing Secure — {name}", "LOW",
                        f"Set-Cookie: {cookie[:120]}", url, "Add Secure flag to all session cookies")
        else:
            print_check(f"Cookie '{name}' Secure", 'SAFE')

        if 'samesite' not in cl:
            print_check(f"Cookie '{name}' Missing SameSite", 'FOUND', f"Cookie: {cookie[:80]}")
            add_finding("Cookies", f"Session Cookie Missing SameSite — {name}", "INFO",
                        f"Set-Cookie: {cookie[:120]}", url, "Add SameSite=Strict or Lax")
        else:
            print_check(f"Cookie '{name}' SameSite", 'SAFE')


def check_open_redirect(base):
    section("Open Redirect", "↩")
    params = ['url', 'redirect', 'next', 'return', 'goto', 'redir', 'ReturnUrl', 'returnUrl',
              'redirect_uri', 'callback', 'out', 'destination', 'link', 'to']
    payloads = ['https://evil.com', '//evil.com', '/\\evil.com', 'https:evil.com']
    b = base.rstrip('/')
    found_redirect = False

    for param in params:
        for payload in payloads[:1]:  # test first payload per param
            url = f"{b}?{param}={urllib.parse.quote(payload)}"
            r = req(url, allow_redirects=False)
            if r and r.status_code in [301, 302, 303, 307, 308]:
                loc = r.headers.get('Location', '')
                if 'evil.com' in loc or payload.lstrip('/') in loc:
                    print_check(f"Open Redirect via ?{param}=", 'FOUND', f"Redirects to: {loc[:80]}")
                    add_finding("Open Redirect", f"Open Redirect via Parameter '{param}'", "LOW",
                                f"?{param}={payload} → Location: {loc}", url,
                                "Validate redirect targets against a whitelist")
                    found_redirect = True
                    break

    # Test common redirect paths
    redirect_paths = ['/login', '/logout', '/redirect', '/out', '/go']
    for path in redirect_paths:
        for payload in payloads[:1]:
            url = f"{b}{path}?url={urllib.parse.quote(payload)}"
            r = req(url, allow_redirects=False)
            if r and r.status_code in [301, 302, 303, 307, 308]:
                loc = r.headers.get('Location', '')
                if 'evil.com' in loc:
                    print_check(f"Open Redirect via {path}", 'FOUND', f"→ {loc[:80]}")
                    add_finding("Open Redirect", f"Open Redirect at {path}", "LOW",
                                f"Location: {loc}", url, "Validate redirect targets")
                    found_redirect = True

    if not found_redirect:
        print_check("Open Redirect (all params tested)", 'SAFE')


def check_directory_listing(base):
    section("Directory Listing", "📂")
    b = base.rstrip('/')
    dirs = ['uploads', 'images', 'files', 'assets', 'static', 'backup',
            'media', 'docs', 'data', 'logs', 'temp', 'tmp', 'old']
    found_any = False
    for d in dirs:
        url = f"{b}/{d}/"
        r = req(url)
        if not r:
            continue
        if r.status_code == 200 and ('index of' in r.text.lower() or 'parent directory' in r.text.lower()):
            print_check(f"Directory Listing /{d}/", 'FOUND', f"HTTP 200 — Index listing exposed")
            add_finding("Directory Listing", f"Directory Listing Enabled: /{d}/", "LOW",
                        f"HTTP 200 with 'Index of' at /{d}/", f"{b}/{d}/",
                        "Disable directory listing in server config (Options -Indexes)")
            found_any = True
        elif r.status_code == 200:
            print_check(f"Directory /{d}/", 'INFO', f"HTTP 200 (no listing)")
        else:
            print_check(f"Directory /{d}/", 'SAFE', f"HTTP {r.status_code}")

    if not found_any:
        pass


def check_admin_panels(base):
    section("Admin Panel Exposure", "⚙")
    b = base.rstrip('/')
    panels = [
        'admin', 'administrator', 'wp-admin', 'cpanel', 'phpmyadmin',
        'manager', 'admin-panel', 'dashboard', 'console', 'control',
        'backend', 'management', 'admin/login', 'admin/dashboard',
        'wp-login.php', 'admin.php', 'login.php', 'signin',
        'adminer.php', 'adminer', 'db', 'database'
    ]
    for panel in panels:
        r = req(f"{b}/{panel}")
        if not r:
            continue
        if r.status_code == 200:
            print_check(f"Admin Panel /{panel}", 'FOUND', f"HTTP 200 — publicly accessible")
            add_finding("Admin Exposure", f"Admin Panel Accessible: /{panel}", "LOW",
                        f"HTTP 200 at /{panel}", f"{b}/{panel}",
                        "Restrict admin panel to specific IPs or add 2FA")
        elif r.status_code in [301, 302]:
            loc = r.headers.get('Location', '')
            print_check(f"Admin Panel /{panel}", 'INFO', f"Redirects to {loc[:60]}")
        elif r.status_code == 403:
            print_check(f"Admin Panel /{panel}", 'INFO', f"HTTP 403 — exists but forbidden")
        else:
            print_check(f"Admin Panel /{panel}", 'SAFE', f"HTTP {r.status_code}")


def check_ssl_tls(base):
    section("SSL / TLS Issues", "🔒")
    parsed = urllib.parse.urlparse(base)
    host = parsed.netloc or parsed.path

    # HTTP → HTTPS redirect
    http_url = 'http://' + host.lstrip('/')
    r = req(http_url, allow_redirects=False)
    if r:
        if r.status_code in [301, 302, 307, 308]:
            loc = r.headers.get('Location', '')
            if 'https://' in loc:
                print_check("HTTP → HTTPS Redirect", 'SAFE', f"Redirects to HTTPS")
            else:
                print_check("HTTP → HTTPS Redirect", 'FOUND', f"Redirects to: {loc}")
        elif r.status_code == 200:
            print_check("HTTP Accessible (no HTTPS redirect)", 'FOUND',
                        f"HTTP 200 without redirect — plaintext access possible")
            add_finding("SSL/TLS", "HTTP Available Without HTTPS Redirect", "LOW",
                        f"HTTP {r.status_code} without redirect", http_url,
                        "Add 301 redirect from HTTP to HTTPS")
        else:
            print_check("HTTP → HTTPS Redirect", 'SAFE', f"HTTP {r.status_code}")
    else:
        print_check("HTTP Accessible Check", 'SAFE', "HTTP not accessible")

    # HSTS check (already covered in headers but re-emphasize)
    if base.startswith('https://'):
        rh = req(base)
        if rh:
            hsts = rh.headers.get('Strict-Transport-Security', '')
            if 'includesubdomains' in hsts.lower():
                print_check("HSTS includeSubDomains", 'SAFE', hsts[:80])
            elif hsts:
                print_check("HSTS Missing includeSubDomains", 'FOUND', f"HSTS: {hsts}")
                add_finding("SSL/TLS", "HSTS Missing includeSubDomains", "INFO",
                            f"Strict-Transport-Security: {hsts}", base,
                            "Add includeSubDomains to HSTS header")
            else:
                print_check("HSTS Header", 'FOUND', "Missing entirely")

    # Mixed content
    rp = req(base)
    if rp and base.startswith('https://'):
        import re
        mixed = re.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', rp.text)
        if mixed:
            print_check("Mixed Content (HTTP resources on HTTPS)", 'FOUND',
                        f"{len(mixed)} HTTP resource(s) found")
            add_finding("SSL/TLS", "Mixed Content — HTTP Resources on HTTPS Page", "INFO",
                        f"Examples: {str(mixed[:2])[:120]}", base,
                        "Serve all resources over HTTPS")
        else:
            print_check("Mixed Content", 'SAFE')


def run_web_scan(target):
    print(f"\n{bold(cyan('[ WEB MODE ]'))} Target: {yellow(target)}\n")
    check_security_headers(target)
    check_info_disclosure(target)
    check_sensitive_files(target)
    check_http_methods(target)
    check_cors(target)
    check_cookies(target)
    check_open_redirect(target)
    check_directory_listing(target)
    check_admin_panels(target)
    check_ssl_tls(target)


# ─────────────────────────────────────────────────────────────
# API MODE
# ─────────────────────────────────────────────────────────────

def check_api_docs(base):
    section("API Documentation Exposure", "📚")
    b = base.rstrip('/')
    doc_paths = [
        ('/swagger',              'Swagger UI'),
        ('/swagger-ui.html',      'Swagger UI HTML'),
        ('/swagger-ui',           'Swagger UI'),
        ('/swagger.json',         'Swagger JSON'),
        ('/swagger.yaml',         'Swagger YAML'),
        ('/openapi.json',         'OpenAPI JSON'),
        ('/openapi.yaml',         'OpenAPI YAML'),
        ('/api/docs',             'API Docs'),
        ('/api/swagger',          'API Swagger'),
        ('/api/openapi.json',     'API OpenAPI JSON'),
        ('/docs',                 'Docs Page'),
        ('/redoc',                'ReDoc UI'),
        ('/api/redoc',            'API ReDoc'),
        ('/v1/docs',              'v1 Docs'),
        ('/v2/docs',              'v2 Docs'),
        ('/graphql',              'GraphQL Endpoint'),
        ('/graphiql',             'GraphiQL IDE'),
        ('/playground',           'GraphQL Playground'),
        ('/altair',               'Altair GraphQL'),
        ('/api/graphql',          'API GraphQL'),
        ('/postman_collection.json','Postman Collection'),
        ('/postman_environment.json','Postman Environment'),
        ('/api-collection.json',  'API Collection'),
        ('/.well-known/openid-configuration', 'OpenID Config'),
        ('/oauth/.well-known/openid-configuration', 'OAuth OIDC Config'),
    ]

    for path, name in doc_paths:
        r = req(b + path)
        if not r:
            continue
        if r.status_code == 200:
            size = len(r.content)
            print_check(f"{name} ({path})", 'FOUND', f"HTTP 200 | {size} bytes")
            add_finding("API Docs", f"{name} Exposed", "LOW",
                        f"HTTP 200 at {b+path}", b + path,
                        "Restrict API docs to authenticated users or disable in production")
        else:
            print_check(f"{name}", 'SAFE', f"HTTP {r.status_code}")


def check_graphql(base):
    section("GraphQL Issues", "◉")
    b = base.rstrip('/')
    gql_endpoints = ['/graphql', '/api/graphql', '/v1/graphql', '/gql']

    for ep in gql_endpoints:
        url = b + ep

        # Introspection
        payload = '{"query":"{ __schema { types { name } } }"}'
        r = req(url, method='POST',
                headers={'Content-Type': 'application/json'},
                data=payload)
        if r and r.status_code == 200:
            try:
                j = r.json()
                if '__schema' in str(j) or 'types' in str(j.get('data', {})):
                    print_check(f"GraphQL Introspection Enabled ({ep})", 'FOUND',
                                f"Schema exposed at {ep}")
                    add_finding("GraphQL", "GraphQL Introspection Enabled", "LOW",
                                f"__schema query returned data at {ep}", url,
                                "Disable introspection in production GraphQL config")
                else:
                    print_check(f"GraphQL Introspection ({ep})", 'SAFE')
            except Exception:
                print_check(f"GraphQL Introspection ({ep})", 'INFO', "Non-JSON response")

            # Field suggestions
            typo_payload = '{"query":"{ __typenme }"}'
            rs = req(url, method='POST',
                     headers={'Content-Type': 'application/json'},
                     data=typo_payload)
            if rs and 'suggest' in (rs.text or '').lower():
                print_check(f"GraphQL Field Suggestions ({ep})", 'FOUND',
                            "Server returns field suggestions on typos")
                add_finding("GraphQL", "GraphQL Field Suggestions Enabled", "INFO",
                            f"Suggestions returned at {ep}", url,
                            "Disable field suggestions to avoid schema leakage")
            else:
                print_check(f"GraphQL Field Suggestions ({ep})", 'SAFE')

            # Batching
            batch_payload = '[{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"}]'
            rb = req(url, method='POST',
                     headers={'Content-Type': 'application/json'},
                     data=batch_payload)
            if rb and rb.status_code == 200 and isinstance(rb.json() if rb else None, list):
                print_check(f"GraphQL Batching Enabled ({ep})", 'FOUND',
                            "Array queries accepted — rate limit bypass possible")
                add_finding("GraphQL", "GraphQL Batching Attack Possible", "LOW",
                            f"Batched queries accepted at {ep}", url,
                            "Disable or limit query batching")
            else:
                print_check(f"GraphQL Batching ({ep})", 'SAFE')
        else:
            print_check(f"GraphQL Endpoint ({ep})", 'SAFE',
                        f"HTTP {r.status_code if r else 'N/A'}")


def check_api_versions(base):
    section("API Version Enumeration", "🔢")
    b = base.rstrip('/')
    versions = ['v1', 'v2', 'v3', 'v4', 'v1.0', 'v2.0', 'api/v1', 'api/v2',
                'api/v3', 'v1/api', 'v2/api', '1', '2', 'latest', 'beta', 'dev', 'alpha']
    for v in versions:
        r = req(f"{b}/{v}/")
        if not r:
            continue
        if r.status_code in [200, 201]:
            print_check(f"API Version /{v}/", 'FOUND',
                        f"HTTP {r.status_code} — old/extra version accessible")
            add_finding("API Versions", f"Old API Version Accessible: /{v}/", "LOW",
                        f"HTTP {r.status_code} at /{v}/", f"{b}/{v}/",
                        "Deprecate and remove old API versions, or apply same security controls")
        elif r.status_code == 403:
            print_check(f"API Version /{v}/", 'INFO', f"HTTP 403 (exists but forbidden)")
        else:
            print_check(f"API Version /{v}/", 'SAFE', f"HTTP {r.status_code}")


def check_api_methods(base):
    section("HTTP Method Testing on API Endpoints", "⚙")
    b = base.rstrip('/')
    endpoints = ['/api/', '/api/v1/', '/api/user', '/api/users', '/api/items', '/api/data']

    for ep in endpoints:
        url = b + ep
        for method in ['PUT', 'DELETE', 'PATCH']:
            r = req(url, method=method,
                    headers={'Content-Type': 'application/json'},
                    data='{"test":"t4scanner"}')
            if not r:
                continue
            if r.status_code not in [405, 404, 501, 400, 403]:
                print_check(f"HTTP {method} on {ep}", 'FOUND',
                            f"HTTP {r.status_code} — method not blocked")
                add_finding("API Methods", f"HTTP {method} Allowed on {ep}", "LOW",
                            f"HTTP {r.status_code}", url,
                            f"Restrict {method} to authenticated, authorized requests only")
            else:
                print_check(f"HTTP {method} on {ep}", 'SAFE', f"HTTP {r.status_code}")


def check_rate_limiting(base):
    section("Rate Limiting", "⏱")
    b = base.rstrip('/')
    auth_endpoints = ['/api/login', '/api/auth', '/api/signin', '/api/v1/auth/login',
                      '/login', '/signin', '/api/v1/login', '/api/user/login']

    tested = False
    for ep in auth_endpoints:
        url = b + ep
        r_test = req(url, method='POST',
                     headers={'Content-Type': 'application/json'},
                     data='{"username":"test@test.com","password":"wrongpass"}')
        if not r_test or r_test.status_code == 404:
            continue

        tested = True
        # Send 10 rapid requests
        statuses = []
        for i in range(10):
            r = req(url, method='POST',
                    headers={'Content-Type': 'application/json'},
                    data=f'{{"username":"ratelimitcheck{i}@test.com","password":"wrongpass{i}"}}')
            if r:
                statuses.append(r.status_code)
            time.sleep(0.1)

        if statuses:
            if 429 in statuses:
                print_check(f"Rate Limiting on {ep}", 'SAFE', f"Got 429 after {statuses.index(429)+1} requests")
            else:
                unique = list(set(statuses))
                print_check(f"Rate Limiting Missing on {ep}", 'FOUND',
                            f"10 requests → only codes {unique} (no 429)")
                add_finding("Rate Limiting", f"No Rate Limiting on {ep}", "LOW",
                            f"10 POST requests returned only: {unique}", url,
                            "Implement rate limiting / CAPTCHA on auth endpoints")
        break

    if not tested:
        print_check("Rate Limiting (no auth endpoint found)", 'INFO', "Manually test /login or /api/auth")

    # Check rate limit response headers
    r = req(b + '/api/')
    if r:
        rl_headers = {k.lower() for k in r.headers}
        rl_present = any(h in rl_headers for h in ['x-ratelimit-limit', 'x-rate-limit-limit', 'retry-after'])
        if not rl_present:
            print_check("Rate-Limit Headers Missing", 'FOUND', "No X-RateLimit-* headers in response")
            add_finding("Rate Limiting", "Rate Limit Headers Missing", "INFO",
                        "No X-RateLimit-Limit or Retry-After headers", b + '/api/',
                        "Add X-RateLimit-Limit, X-RateLimit-Remaining headers")
        else:
            print_check("Rate-Limit Headers Present", 'SAFE')


def check_jwt_issues(base):
    section("JWT / Authentication Issues", "🔑")
    b = base.rstrip('/')
    protected_paths = ['/api/me', '/api/user', '/api/profile', '/api/v1/me', '/api/account']

    # Test alg:none JWT
    # Header: {"alg":"none","typ":"JWT"} Payload: {"user_id":1,"email":"admin@test.com","role":"admin"}
    none_token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyX2lkIjoxLCJlbWFpbCI6ImFkbWluQHRlc3QuY29tIiwicm9sZSI6ImFkbWluIn0."

    tested_jwt = False
    for path in protected_paths:
        url = b + path
        r = req(url, headers={'Authorization': f'Bearer {none_token}'})
        if not r:
            continue
        if r.status_code == 200:
            print_check(f"JWT alg:none Accepted ({path})", 'FOUND',
                        f"HTTP 200 with unsigned token — auth bypass!")
            add_finding("JWT", "JWT Algorithm None Accepted — Auth Bypass", "LOW",
                        f"alg:none token returned HTTP 200 at {path}", url,
                        "Validate JWT algorithm server-side, reject 'none'")
            tested_jwt = True
        elif r.status_code in [401, 403, 422]:
            print_check(f"JWT alg:none ({path})", 'SAFE', f"HTTP {r.status_code} — rejected")
            tested_jwt = True
        if tested_jwt:
            break

    if not tested_jwt:
        print_check("JWT alg:none Test", 'INFO', "No protected endpoint responded — test manually")

    # JWT in URL
    r = req(b)
    if r:
        import re
        url_tokens = re.findall(r'[?&](token|jwt|auth|access_token)=([A-Za-z0-9._-]{20,})', r.url)
        if url_tokens:
            print_check("JWT / Token in URL", 'FOUND', f"Token param in URL: {url_tokens[0][0]}")
            add_finding("JWT", "JWT/Token Exposed in URL", "LOW",
                        f"Token in URL query param: {url_tokens[0][0]}", r.url,
                        "Use Authorization header instead of URL params for tokens")
        else:
            print_check("JWT / Token in URL", 'SAFE')

    # Missing Authorization header handling
    for path in protected_paths:
        r = req(b + path)  # no auth
        if r and r.status_code == 200:
            print_check(f"Unauthenticated Access ({path})", 'FOUND',
                        f"HTTP 200 without any auth token at {path}")
            add_finding("JWT", f"Unauthenticated Access to Protected Endpoint", "LOW",
                        f"HTTP 200 at {path} without Authorization header", b + path,
                        "Require valid JWT/session for all protected endpoints")
            break
    else:
        print_check("Protected Endpoint Auth Check", 'SAFE')


def check_api_info_disclosure(base):
    section("API Information Disclosure", "📡")
    b = base.rstrip('/')

    # Verbose error messages
    error_paths = ['/api/user/99999999999', '/api/items/invalid__id',
                   '/api/v1/notexist', '/api/undefined']
    for path in error_paths:
        r = req(b + path)
        if not r:
            continue
        if r.status_code in [400, 404, 500]:
            body = r.text.lower()
            leaks = ['exception', 'stack', 'traceback', '/var/', 'c:\\', 'sql', 'query', 'database', 'mysqli', 'pg_query']
            hit = next((l for l in leaks if l in body), None)
            if hit:
                print_check(f"Verbose Error ({path})", 'FOUND',
                            f"Keyword '{hit}' in error response")
                add_finding("API Info", f"Verbose Error Message at {path}", "INFO",
                            f"'{hit}' in {r.status_code} response", b + path,
                            "Return generic error messages, log details server-side")
                break
        print_check(f"Error Response ({path})", 'SAFE', f"HTTP {r.status_code}")
        break

    # Internal IP in headers
    r = req(b + '/api/')
    if r:
        import re
        all_headers = str(dict(r.headers))
        private_ips = re.findall(r'\b(10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b', all_headers)
        if private_ips:
            print_check("Internal IP in Headers", 'FOUND', f"IP: {private_ips[0]}")
            add_finding("API Info", "Internal IP Disclosure in Headers", "INFO",
                        f"IP {private_ips[0]} in response headers", b + '/api/',
                        "Remove internal IPs from headers (X-Forwarded-For, Via, X-Backend)")
        else:
            print_check("Internal IP in Headers", 'SAFE')

        # Interesting debug/health endpoints
        debug_paths = ['/debug', '/env', '/actuator', '/actuator/env', '/actuator/health',
                       '/actuator/mappings', '/actuator/beans', '/health', '/metrics',
                       '/server-status', '/_debug', '/info', '/diagnostics', '/console']
        for dp in debug_paths:
            dr = req(b + dp)
            if dr and dr.status_code == 200 and len(dr.content) > 50:
                print_check(f"Debug/Health Endpoint ({dp})", 'FOUND',
                            f"HTTP 200 | {len(dr.content)} bytes")
                add_finding("API Info", f"Debug/Health Endpoint Exposed: {dp}", "LOW",
                            f"HTTP 200 at {b+dp}", b + dp,
                            "Restrict debug endpoints to localhost or admin IPs only")
            elif dr and dr.status_code == 403:
                print_check(f"Debug/Health Endpoint ({dp})", 'INFO', "HTTP 403")
            else:
                sc = dr.status_code if dr else 'N/A'
                print_check(f"Debug Endpoint ({dp})", 'SAFE', f"HTTP {sc}")


def check_mass_assignment(base):
    section("Mass Assignment & IDOR", "🧩")
    b = base.rstrip('/')

    # Mass assignment test
    register_endpoints = ['/api/register', '/api/v1/register', '/api/signup',
                          '/api/user/create', '/api/users']
    for ep in register_endpoints:
        url = b + ep
        payload = json.dumps({
            "username": f"t4scanner_{int(time.time())}",
            "email": f"t4scanner_{int(time.time())}@test.com",
            "password": "T4Test@12345",
            "role": "admin",
            "isAdmin": True,
            "is_verified": True,
            "is_active": True,
            "plan": "enterprise",
            "credits": 99999
        })
        r = req(url, method='POST',
                headers={'Content-Type': 'application/json'},
                data=payload)
        if not r or r.status_code == 404:
            continue
        if r.status_code in [200, 201]:
            resp_body = r.text.lower()
            if 'admin' in resp_body or 'role' in resp_body or 'verified' in resp_body:
                print_check(f"Mass Assignment ({ep})", 'FOUND',
                            f"Extra fields (role/isAdmin) accepted and possibly reflected in response")
                add_finding("Mass Assignment", f"Potential Mass Assignment at {ep}", "LOW",
                            f"POST with role:admin accepted (HTTP {r.status_code})", url,
                            "Use allowlists / DTOs to explicitly define accepted fields")
            else:
                print_check(f"Mass Assignment ({ep})", 'INFO',
                            f"HTTP {r.status_code} — verify manually if extra fields are stored")
        else:
            print_check(f"Mass Assignment ({ep})", 'SAFE', f"HTTP {r.status_code}")
        break

    # IDOR test — enumerate user IDs
    user_endpoints = ['/api/user/', '/api/users/', '/api/v1/user/', '/api/profile/']
    for ep in user_endpoints:
        ids = ['1', '2', '3', '100', '1000']
        responses = []
        for uid in ids:
            r = req(b + ep + uid)
            if r:
                responses.append((uid, r.status_code, len(r.content)))

        if responses:
            exposed = [(uid, sc, sz) for uid, sc, sz in responses if sc == 200]
            if exposed:
                example = exposed[0]
                print_check(f"IDOR ID Enumeration ({ep})", 'FOUND',
                            f"ID {example[0]} → HTTP 200 | {example[2]} bytes (unauthenticated)")
                add_finding("IDOR", f"IDOR via User ID Enumeration at {ep}", "LOW",
                            f"Unauthenticated access: {ep}{example[0]} → HTTP 200", b + ep + example[0],
                            "Verify ownership/authorization on every object access")
            else:
                print_check(f"IDOR ID Enumeration ({ep})", 'SAFE',
                            f"No 200 responses for IDs: {ids}")
            break


def check_api_cors_issues(base):
    section("API CORS Issues", "🌍")
    b = base.rstrip('/')
    api_endpoints = ['/api/', '/api/v1/', '/api/user', '/api/me', '/api/data']
    origins = [
        ('https://evil.com', 'Arbitrary Origin'),
        ('null', 'Null Origin'),
        ('https://evil' + urllib.parse.urlparse(base).netloc, 'Suffix Bypass'),
    ]

    found_any = False
    for ep in api_endpoints:
        url = b + ep
        for origin, label in origins:
            r = req(url, headers={'Origin': origin})
            if not r:
                continue
            acao = r.headers.get('Access-Control-Allow-Origin', '')
            acac = r.headers.get('Access-Control-Allow-Credentials', '')
            if acao == '*':
                print_check(f"API CORS Wildcard ({ep})", 'FOUND',
                            f"ACAO: * at {ep}")
                add_finding("API CORS", f"API CORS Wildcard at {ep}", "LOW",
                            f"ACAO: *", url, "Restrict CORS to known origins")
                found_any = True
            elif acao and (origin in acao or acao == 'null'):
                cred = f" + ACAC:{acac}" if acac else ""
                print_check(f"API CORS Reflected ({label}, {ep})", 'FOUND',
                            f"Origin reflected: {acao[:60]}{cred}")
                add_finding("API CORS", f"API CORS Origin Reflection — {label}", "LOW",
                            f"ACAO: {acao}{cred}", url,
                            "Validate Origin against whitelist before reflecting")
                found_any = True

    if not found_any:
        print_check("API CORS (all endpoints tested)", 'SAFE')


def run_api_scan(target):
    print(f"\n{bold(purple('[ API MODE ]'))} Target: {yellow(target)}\n")
    check_security_headers(target)
    check_api_docs(target)
    check_graphql(target)
    check_api_versions(target)
    check_api_methods(target)
    check_rate_limiting(target)
    check_jwt_issues(target)
    check_api_info_disclosure(target)
    check_mass_assignment(target)
    check_api_cors_issues(target)
    check_cookies(target)
    check_sensitive_files(target)


# ─────────────────────────────────────────────────────────────
# REPORT
# ─────────────────────────────────────────────────────────────

def print_report(target, mode, duration):
    print(f"\n\n{C.BOLD}{'═'*64}{C.RESET}")
    print(f"{C.BOLD}{C.CYAN}  SCAN COMPLETE — T4 BUG BOUNTY REPORT{C.RESET}")
    print(f"{C.BOLD}{'═'*64}{C.RESET}")
    print(f"  {gray('Target:')}   {yellow(target)}")
    print(f"  {gray('Mode:')}     {cyan(mode.upper())}")
    print(f"  {gray('Duration:')} {duration:.1f}s")
    print(f"  {gray('Checks:')}   {total_checks} total | {green(str(passed_checks))} safe | {red(str(len(findings)))} found")
    print(f"{'─'*64}")

    if not findings:
        print(f"\n  {green('✓')} No T4 vulnerabilities detected. Target appears well-hardened.")
        print(f"  {gray('Consider manual testing for business logic and auth bypass issues.')}")
    else:
        low = [f for f in findings if f['severity'] == 'LOW']
        info = [f for f in findings if f['severity'] == 'INFO']
        print(f"\n  {red(f'⚠  {len(low)} LOW severity')} | {blue(f'{len(info)} INFORMATIONAL')}")
        print()

        for i, f in enumerate(findings, 1):
            sev = red('LOW ') if f['severity'] == 'LOW' else blue('INFO')
            print(f"  {gray(str(i).zfill(2))}. [{sev}] {bold(f['title'])}")
            print(f"      {gray('Category:')} {f['category']}")
            print(f"      {gray('Path:')}     {purple(f['path'])}")
            print(f"      {gray('Evidence:')} {f['evidence'][:100]}")
            print(f"      {gray('Fix:')}      {green(f['recommendation'])}")
            print()

    print(f"{'═'*64}\n")

    # Save report
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_host = urllib.parse.urlparse(target).netloc.replace(':', '_').replace('.', '_')
    report_file = f"t4_report_{safe_host}_{timestamp}.txt"

    with open(report_file, 'w') as fp:
        fp.write(f"T4 BUG BOUNTY SCAN REPORT\n{'='*60}\n")
        fp.write(f"Target:   {target}\n")
        fp.write(f"Mode:     {mode.upper()}\n")
        fp.write(f"Date:     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        fp.write(f"Checks:   {total_checks} | Found: {len(findings)} | Safe: {passed_checks}\n\n")

        if findings:
            fp.write(f"FINDINGS ({len(findings)})\n{'─'*60}\n\n")
            for i, f in enumerate(findings, 1):
                fp.write(f"{i}. [{f['severity']}] {f['title']}\n")
                fp.write(f"   Category:     {f['category']}\n")
                fp.write(f"   URL/Path:     {f['path']}\n")
                fp.write(f"   Evidence:     {f['evidence']}\n")
                fp.write(f"   Remediation:  {f['recommendation']}\n\n")
        else:
            fp.write("No vulnerabilities found.\n")

        fp.write(f"\n--- Generated by T4 Bug Bounty Scanner ---\n")

    print(f"  {green('✓')} Report saved → {bold(report_file)}\n")


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

def menu():
    print(BANNER)
    print(f"  {bold('Select Testing Mode:')}\n")
    print(f"  {cyan('[1]')} 🌐  Web Testing   — Headers, files, CORS, cookies, redirects, admin panels")
    print(f"  {purple('[2]')} ⚡  API Testing   — Swagger, GraphQL, JWT, rate limit, IDOR, mass assignment")
    print(f"  {yellow('[3]')} 🔥  Full Scan     — Run both Web + API testing")
    print(f"  {gray('[0]')} ✕   Exit")
    print()

    while True:
        try:
            choice = input(f"  {bold('Choice [1/2/3/0]:')} ").strip()
            if choice in ['0', '1', '2', '3']:
                return choice
            print(f"  {red('Invalid choice. Enter 1, 2, 3, or 0.')}")
        except KeyboardInterrupt:
            print(f"\n\n  {gray('Exiting...')}")
            sys.exit(0)


def get_target():
    while True:
        try:
            t = input(f"\n  {bold('Enter Target URL')} {gray('(e.g. https://example.com):')} ").strip()
            if not t:
                print(f"  {red('URL cannot be empty.')}")
                continue
            if not t.startswith('http'):
                t = 'https://' + t
            # Validate
            parsed = urllib.parse.urlparse(t)
            if not parsed.netloc:
                print(f"  {red('Invalid URL. Include domain (e.g. https://target.com)')}")
                continue

            # Quick connectivity check
            print(f"\n  {gray('Checking connectivity...')}", end=' ', flush=True)
            r = req(t)
            if r:
                print(green(f"OK (HTTP {r.status_code})"))
            else:
                print(yellow("WARNING: Could not connect. Continuing anyway..."))

            return t
        except KeyboardInterrupt:
            print(f"\n\n  {gray('Exiting...')}")
            sys.exit(0)


def main():
    # CLI args support
    parser = argparse.ArgumentParser(description='T4 Bug Bounty Auto Scanner')
    parser.add_argument('-u', '--url', help='Target URL')
    parser.add_argument('-m', '--mode', choices=['web', 'api', 'full'], help='Scan mode')
    parser.add_argument('-o', '--output', help='Output report file (optional)')
    args = parser.parse_args()

    print(BANNER)
    print(f"  {red(bold('⚠  AUTHORIZED TESTING ONLY'))} — Only scan targets you have permission to test.\n")

    target = args.url
    mode_map = {'web': '1', 'api': '2', 'full': '3'}
    choice = mode_map.get(args.mode) if args.mode else None

    if not target or not choice:
        choice = menu()
        if choice == '0':
            sys.exit(0)
        target = get_target()

    modes = {
        '1': ('web',  [run_web_scan]),
        '2': ('api',  [run_api_scan]),
        '3': ('full', [run_web_scan, run_api_scan]),
    }

    mode_name, scan_fns = modes[choice]
    print(f"\n  {bold('Target:')} {yellow(target)}")
    print(f"  {bold('Mode:')}   {cyan(mode_name.upper())}")
    print(f"  {bold('Start:')}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n  {gray('Press Ctrl+C to stop at any time.')}\n")

    time.sleep(1)
    start = time.time()

    try:
        for fn in scan_fns:
            fn(target)
    except KeyboardInterrupt:
        print(f"\n\n  {yellow('Scan interrupted by user.')}")

    duration = time.time() - start
    print_report(target, mode_name, duration)


if __name__ == '__main__':
    main()
