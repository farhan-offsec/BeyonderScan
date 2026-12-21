"""
headers_cookies — Audits HTTP response security headers, banner disclosure,
and Set-Cookie flags (Secure, HttpOnly, SameSite).
"""

import urllib.error
import urllib.parse
import urllib.request

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "Protects against HTTPS downgrade / SSL-stripping", "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "CSP", "Reduces XSS and unauthorized script injection risk", "Define a strict Content-Security-Policy matching only trusted origins"),
    ("x-frame-options", "X-Frame-Options", "Prevents clickjacking via hidden iframes", "Add: X-Frame-Options: DENY (or SAMEORIGIN)"),
    ("x-content-type-options", "X-Content-Type-Options", "Stops MIME-sniffing attacks", "Add: X-Content-Type-Options: nosniff"),
    ("referrer-policy", "Referrer-Policy", "Prevents sensitive URL paths leaking to third parties", "Add: Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", "Limits browser APIs (camera, mic, geolocation)", "Restrict unused browser features via Permissions-Policy"),
]

DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]


def _inspect_cookies(set_cookies: list[str]) -> list[dict]:
    parsed = []
    for raw in set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip() if parts else "unknown"
        flags = {p.lower() for p in parts[1:]}
        has_secure = "secure" in flags
        has_httponly = "httponly" in flags
        samesite = next((p.split("=", 1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), "MISSING")
        issues = []
        if not has_secure:
            issues.append("missing Secure")
        if not has_httponly:
            issues.append("missing HttpOnly")
        if samesite == "MISSING":
            issues.append("missing SameSite")
        parsed.append({
            "name": name,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": samesite,
            "status": "PASS" if not issues else "WARN",
            "fix": "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies." if issues else "OK",
        })
    return parsed


def audit_http_headers_and_cookies(url: str, timeout: int = 8) -> dict:
    p = urllib.parse.urlparse(url)
    res = {
        "url": url,
        "hostname": p.hostname,
        "port": p.port,
        "status_code": None,
        "present": [],
        "missing": [],
        "disclosures": [],
        "cookies": [],
        "error": None,
    }
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "BeyonderScan/1.0 (Authorized Defensive Hygiene Audit)"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = resp.headers
            res["status_code"] = resp.status
    except urllib.error.HTTPError as err:
        headers = err.headers
        res["status_code"] = err.code
    except Exception as exc:
        res["error"] = str(exc)
        return res

    lower_map = {k.lower(): v for k, v in headers.items()}
    for key, label, impact, fix in SECURITY_HEADERS:
        if key in lower_map:
            res["present"].append({"header": label, "value": lower_map[key]})
        else:
            res["missing"].append({"header": label, "impact": impact, "fix": fix})

    for key in DISCLOSURE_HEADERS:
        if key in lower_map:
            res["disclosures"].append({
                "header": key,
                "value": lower_map[key],
                "fix": f"Suppress or mask verbose `{key}` header in web server config.",
            })

    res["cookies"] = _inspect_cookies(headers.get_all("Set-Cookie") or [])
    return res
