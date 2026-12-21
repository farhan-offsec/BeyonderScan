"""
report — Generates crisp, plain-English Markdown and JSON reports with
Business Impact and Exact Remediation for every finding.
"""

import datetime
import json
from pathlib import Path


def build_markdown_report(label: str, results: dict) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"# BeyonderScan Report — `{label}`",
        f"- **Generated:** `{now}`",
        "- **Mode:** Authorized Defensive Audit & Attack-Surface Drift",
        "",
    ]

    diff = results.get("baseline_diff")
    if diff:
        lines.append("## 1. Attack-Surface Baseline Diff (`baseline_diff`)")
        if not diff["has_previous"]:
            lines.append(f"- First baseline saved from `{diff['source_file']}`. Run again with a newer Nmap XML to see port/service drift.")
        else:
            lines.append(f"- **Compared:** `{diff['previous_timestamp']}` -> `{diff['current_timestamp']}`")
            lines.append(
                f"- **Summary:** **`{len(diff['new_ports'])}` New** | "
                f"**`{len(diff['closed_ports'])}` Closed** | "
                f"**`{len(diff['changed_services'])}` Changed**"
            )
            if diff["new_ports"]:
                lines.append("\n### New Open Ports (Action Required)")
                for item in diff["new_ports"]:
                    lines.append(
                        f"- **[NEW]** `{item['ip']}:{item['port']}` (`{item['service']} {item['version']}`) — "
                        f"*Impact:* {item['impact']} | *Fix:* {item['fix']}"
                    )
            if diff["changed_services"]:
                lines.append("\n### Changed Services")
                for item in diff["changed_services"]:
                    lines.append(
                        f"- **[CHANGED]** `{item['ip']}:{item['port']}`: `{item['old']}` -> `{item['new']}` — "
                        f"*Fix:* {item['fix']}"
                    )
            if diff["closed_ports"]:
                lines.append("\n### Closed Ports (Reduced Exposure)")
                for item in diff["closed_ports"]:
                    lines.append(f"- **[CLOSED]** `{item['ip']}:{item['port']}` (`{item['service']}`)")
        lines.append("")

    tls = results.get("tls")
    if tls:
        lines.append("## 2. TLS / Certificate Audit (`tls_audit`)")
        if tls.get("ok"):
            lines += [
                f"- **Status:** `{tls['status']}` | **Protocol:** `{tls['tls_version']}`",
                f"- **Issuer:** `{tls['issuer']}` | **Expires:** `{tls['expires']}` (`{tls['days_left']}` days left)",
                f"- **Fix:** {tls['fix']}",
            ]
        else:
            lines += [f"- **Status:** `FAIL` — `{tls.get('error')}`", f"- **Fix:** {tls['fix']}"]
        lines.append("")

    http = results.get("http")
    if http:
        lines.append("## 3. Web Headers & Cookie Flags (`headers_cookies`)")
        if http.get("error"):
            lines.append(f"- **Error:** `{http['error']}`")
        else:
            lines.append(f"- **URL:** `{http['url']}` | **HTTP Status:** `{http['status_code']}`")
            if http["missing"]:
                lines.append("\n### Missing Security Headers")
                for m in http["missing"]:
                    lines.append(f"- **[MISSING]** `{m['header']}` — *Impact:* {m['impact']} | *Fix:* {m['fix']}")
            if http["present"]:
                lines.append("\n### Present Headers")
                for p in http["present"]:
                    lines.append(f"- **[PASS]** `{p['header']}`: `{p['value']}`")
            if http["disclosures"]:
                lines.append("\n### Banner Disclosures")
                for d in http["disclosures"]:
                    lines.append(f"- **[INFO]** `{d['header']}` exposes `{d['value']}` — *Fix:* {d['fix']}")
            if http["cookies"]:
                lines.append("\n### Cookie Security Flags")
                for c in http["cookies"]:
                    lines.append(
                        f"- **[{c['status']}]** `{c['name']}` (Secure=`{c['secure']}`, "
                        f"HttpOnly=`{c['httponly']}`, SameSite=`{c['samesite']}`) — *Fix:* {c['fix']}"
                    )
        lines.append("")

    return "\n".join(lines)


def save_reports(label: str, results: dict, md_text: str, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in label)
    md_path = out_dir / f"{safe}_report.md"
    json_path = out_dir / f"{safe}_report.json"
    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return md_path, json_path
