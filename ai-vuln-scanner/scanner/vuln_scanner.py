import requests
import re
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

HEADERS = {"User-Agent": "Mozilla/5.0 (SecurityScanner/1.0 Educational Research)"}

# ── SQLi payloads ──────────────────────────────────────────────────────────────
SQLI_PAYLOADS = ["'", "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1", "1; DROP TABLE users--"]
SQLI_ERRORS   = ["sql syntax", "mysql_fetch", "ORA-", "syntax error", "unclosed quotation",
                 "pg_query", "sqlite_", "Warning: mysql"]

# ── XSS payloads ───────────────────────────────────────────────────────────────
XSS_PAYLOADS  = ['<script>alert(1)</script>', '"><script>alert(1)</script>',
                 '<img src=x onerror=alert(1)>', "javascript:alert(1)"]

# ── Security header checks ─────────────────────────────────────────────────────
SECURITY_HEADERS = {
    "X-Frame-Options":          "Missing X-Frame-Options (Clickjacking risk)",
    "X-Content-Type-Options":   "Missing X-Content-Type-Options",
    "Content-Security-Policy":  "Missing Content-Security-Policy",
    "Strict-Transport-Security":"Missing HSTS header",
    "X-XSS-Protection":         "Missing X-XSS-Protection",
}

# ──────────────────────────────────────────────────────────────────────────────
def _inject_param(url, param, payload):
    """Return URL with one query param replaced by payload."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [payload]
    new_query = urlencode(params, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def check_sqli(url):
    findings = []
    parsed   = urlparse(url)
    params   = parse_qs(parsed.query)
    if not params:
        return findings

    for param in params:
        for payload in SQLI_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                r = requests.get(test_url, headers=HEADERS, timeout=5, verify=False)
                for err in SQLI_ERRORS:
                    if err.lower() in r.text.lower():
                        findings.append({
                            "vuln_type":   "SQL Injection",
                            "severity":    "High",
                            "url":         test_url,
                            "description": f"Possible SQLi on param '{param}' with payload: {payload}",
                        })
                        break
            except Exception:
                pass
    return findings


def check_xss(url):
    findings = []
    parsed   = urlparse(url)
    params   = parse_qs(parsed.query)
    if not params:
        return findings

    for param in params:
        for payload in XSS_PAYLOADS:
            test_url = _inject_param(url, param, payload)
            try:
                r = requests.get(test_url, headers=HEADERS, timeout=5, verify=False)
                if payload in r.text:
                    findings.append({
                        "vuln_type":   "Cross-Site Scripting (XSS)",
                        "severity":    "High",
                        "url":         test_url,
                        "description": f"Reflected XSS on param '{param}' with payload: {payload}",
                    })
                    break
            except Exception:
                pass
    return findings


def check_security_headers(url):
    findings = []
    try:
        r = requests.get(url, headers=HEADERS, timeout=5, verify=False)
        for header, message in SECURITY_HEADERS.items():
            if header not in r.headers:
                findings.append({
                    "vuln_type":   "Missing Security Header",
                    "severity":    "Medium",
                    "url":         url,
                    "description": message,
                })
    except Exception:
        pass
    return findings


def check_open_redirect(url):
    findings = []
    parsed   = urlparse(url)
    params   = parse_qs(parsed.query)
    redirect_params = [p for p in params if any(
        k in p.lower() for k in ["redirect", "url", "next", "return", "goto"]
    )]
    for param in redirect_params:
        test_url = _inject_param(url, param, "https://evil.com")
        try:
            r = requests.get(test_url, headers=HEADERS, timeout=5,
                             allow_redirects=False, verify=False)
            if r.status_code in (301, 302) and "evil.com" in r.headers.get("Location", ""):
                findings.append({
                    "vuln_type":   "Open Redirect",
                    "severity":    "Medium",
                    "url":         test_url,
                    "description": f"Open redirect via param '{param}'",
                })
        except Exception:
            pass
    return findings


def check_directory_listing(url):
    findings = []
    paths    = ["/admin", "/backup", "/.git", "/config", "/uploads", "/tmp", "/logs"]
    base     = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    for path in paths:
        try:
            r = requests.get(base + path, headers=HEADERS, timeout=4, verify=False)
            if r.status_code == 200 and any(
                k in r.text.lower() for k in ["index of", "directory listing", "parent directory"]
            ):
                findings.append({
                    "vuln_type":   "Directory Listing / Exposed Path",
                    "severity":    "Medium",
                    "url":         base + path,
                    "description": f"Directory listing exposed at {path}",
                })
        except Exception:
            pass
    return findings


def check_csrf(url):
    """Check forms missing CSRF tokens."""
    findings = []
    try:
        r    = requests.get(url, headers=HEADERS, timeout=5, verify=False)
        soup = BeautifulSoup(r.text, "html.parser")
        for form in soup.find_all("form", method=lambda m: m and m.lower() == "post"):
            inputs = [i.get("name", "").lower() for i in form.find_all("input")]
            has_csrf = any("csrf" in n or "token" in n for n in inputs)
            if not has_csrf:
                findings.append({
                    "vuln_type":   "Missing CSRF Token",
                    "severity":    "Medium",
                    "url":         url,
                    "description": "POST form found without CSRF token.",
                })
    except Exception:
        pass
    return findings


# ── Master scanner ─────────────────────────────────────────────────────────────
def scan_url(url):
    """Run all checks against a single URL and return combined findings."""
    print(f"[*] Scanning: {url}")
    results = []
    results += check_sqli(url)
    results += check_xss(url)
    results += check_security_headers(url)
    results += check_open_redirect(url)
    results += check_directory_listing(url)
    results += check_csrf(url)
    return results


def scan_all(urls):
    """Scan a list of URLs."""
    all_findings = []
    for url in urls:
        all_findings += scan_url(url)
    return all_findings
