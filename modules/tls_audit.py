"""
tls_audit — Checks TLS protocol version, certificate expiry, and issuer
for authorized HTTPS endpoints.
"""

import datetime
import socket
import ssl


def check_tls(hostname: str, port: int = 443, timeout: int = 8) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "Unknown"
                not_after_raw = cert.get("notAfter", "")
                not_after = datetime.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=datetime.timezone.utc
                )
                days_left = (not_after - datetime.datetime.now(datetime.timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))

                weak_proto = proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2")
                if weak_proto:
                    status = "HIGH"
                    fix = "Disable TLS 1.0/1.1 immediately; enforce TLS 1.2+ or TLS 1.3."
                elif days_left <= 14:
                    status = "MEDIUM"
                    fix = "Renew SSL/TLS certificate immediately before outage/warnings."
                else:
                    status = "PASS"
                    fix = "No action needed; keep auto-renewal enabled."

                return {
                    "ok": True,
                    "hostname": hostname,
                    "port": port,
                    "tls_version": proto,
                    "subject": subject.get("commonName", hostname),
                    "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                    "expires": not_after.strftime("%Y-%m-%d"),
                    "days_left": days_left,
                    "status": status,
                    "fix": fix,
                }
    except Exception as exc:
        return {
            "ok": False,
            "hostname": hostname,
            "port": port,
            "status": "FAIL",
            "error": str(exc),
            "fix": "Verify valid certificate chain, hostname match, and local CA trust store.",
        }
