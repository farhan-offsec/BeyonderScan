# BeyonderScan v1

Modular, zero-dependency Python **defensive attack-surface drift & web hygiene auditor** built for authorized lab environments and security reviews.

## Modules Included (v1)
- **`baseline_diff`** (`modules/baseline_diff.py`): Parses Nmap XML output, stores historical snapshots in SQLite, and highlights **`[NEW]`**, **`[CLOSED]`**, and **`[CHANGED]`** ports/services between scans.
- **`tls_audit`** (`modules/tls_audit.py`): Checks TLS version, certificate expiry days remaining, and issuer.
- **`headers_cookies`** (`modules/headers_cookies.py`): Audits security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), server banner disclosures, and `Set-Cookie` flags.
- **`report`** (`modules/report.py`): Outputs plain-English **Markdown** and **JSON** reports with Business Impact + Exact Fix.

## Install on Kali Linux (Global Command)
```bash
git clone https://github.com/farhan-offsec/BeyonderScan.git
cd BeyonderScan
pipx install -e .
# OR without pipx:
# sudo ln -sf "$(pwd)/beyonder_scan.py" /usr/local/bin/beyonder-scan && chmod +x beyonder_scan.py
```

## Quick Test Usage
```bash
# Step 1: Save baseline from an authorized lab Nmap XML
beyonder-scan --xml samples/lab_day1.xml

# Step 2: Compare a newer scan against the saved baseline
beyonder-scan --xml samples/lab_day2.xml

# Audit an authorized web target for headers, cookies & TLS
beyonder-scan --url http://127.0.0.1:8088
```

## Legal Disclaimer
Use only on networks, VMs, and websites you own or have explicit written authorization to audit.
