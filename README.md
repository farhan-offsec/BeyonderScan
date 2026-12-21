# BeyonderScan v1

> **Modular, zero-dependency Python framework for Attack-Surface Drift Monitoring & Defensive Web/TLS Hygiene Auditing.**

Built by **Farhan Khan (`farhan-offsec`)** for authorized labs, homelabs, and defensive security reviews.

---

## Why Use BeyonderScan Instead of Raw Nmap Alone?
Raw `nmap` tells you what is open **right now** — then leaves you to manually compare old logs and translate raw output for stakeholders.

**BeyonderScan turns raw scan data into actionable, change-aware security reports:**
- **Catches Drift Automatically:** Compares today's scan against your saved SQLite baseline and immediately flags **`[NEW]`**, **`[CLOSED]`**, and **`[CHANGED]`** ports/services.
- **Zero External Dependencies:** Pure Python standard library (`3.9+`) — runs cleanly on **Kali Linux, Ubuntu, macOS, and Windows** with no fragile dependency chains.
- **Actionable Reports, Not Noise:** Generates clean **Markdown** and **JSON** reports with plain-English **Impact** and **Exact Fix (Remediation)** for every finding.
- **Modular Plug-in Design:** Drop new checks into `modules/` without modifying the core CLI.

---

## Modules Included (v1)

| Module | File | What It Checks |
| :--- | :--- | :--- |
| **`baseline_diff`** | `modules/baseline_diff.py` | Parses Nmap XML (`-oX`), stores historical snapshots in SQLite, and detects new, closed, or changed services. |
| **`tls_audit`** | `modules/tls_audit.py` | Checks TLS protocol version (`TLS 1.0/1.1` warnings), certificate issuer, expiry date, and days remaining. |
| **`headers_cookies`** | `modules/headers_cookies.py` | Audits `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server banner disclosures, and `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`). |
| **`report`** | `modules/report.py` | Exports stakeholder-ready Markdown & JSON reports with Business Impact + Remediation. |

---

## Install on Kali Linux (Global CLI Command)

```bash
git clone https://github.com/farhan-offsec/BeyonderScan.git
cd BeyonderScan
pipx install -e .
```

*(If `pipx` is not installed, symlink it directly in 1 second:)*
```bash
chmod +x beyonder_scan.py
sudo ln -sf "$(pwd)/beyonder_scan.py" /usr/local/bin/beyonder-scan
```

---

## Quick Start (Authorized Lab Demo)

```bash
# 1. Save Day 1 baseline from Nmap XML
beyonder-scan --xml samples/lab_day1.xml

# 2. Compare Day 2 scan against baseline (shows NEW / CLOSED / CHANGED)
beyonder-scan --xml samples/lab_day2.xml

# 3. Run web headers, cookies & TLS hygiene check on an authorized target
beyonder-scan --url http://127.0.0.1:8088
```

### Example `baseline_diff` Output
```markdown
- Compared: 2026-12-21 16:33:04 UTC -> 2026-12-21 16:33:04 UTC
- Summary: 1 New | 1 Closed | 1 Changed
- [NEW]     192.168.100.8:3306/tcp (mysql MySQL 5.7)
- [CHANGED] 192.168.100.8:22/tcp: ssh OpenSSH 5.3p1 -> ssh OpenSSH 8.9p1
- [CLOSED]  192.168.100.8:21/tcp (ftp)
```

---

## Roadmap
- **v1.1:** DNS email-spoofing hygiene module (`SPF` / `DMARC`)
- **v1.2:** Local repository secret-leak guard (`.env`, API keys, `.pem` checks)
- **v1.3:** HTML/PDF executive report export

---

## Legal Disclaimer
Use **BeyonderScan** strictly on networks, lab VMs, and web applications you own or have explicit written authorization to audit.
