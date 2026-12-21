#!/usr/bin/env python3
"""
BeyonderScan v1 — Modular Defensive Attack-Surface & Hygiene Auditor
Author: Farhan Khan (farhan-offsec)

Zero third-party dependencies. Works on both Windows and Kali Linux (Python 3.9+).
Designed strictly for authorized labs, owned infrastructure, and defensive hygiene reviews.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from modules.baseline_diff import parse_nmap_xml, save_and_diff
from modules.headers_cookies import audit_http_headers_and_cookies
from modules.report import build_markdown_report, save_reports
from modules.tls_audit import check_tls


def main():
    parser = argparse.ArgumentParser(
        prog="beyonder-scan",
        description="BeyonderScan v1 — Modular Defensive Hygiene & Attack-Surface Drift Auditor",
    )
    parser.add_argument(
        "--xml",
        help="Path to an authorized Nmap XML output file (e.g. nmap -sV -oX scan.xml 192.168.100.8)",
    )
    parser.add_argument(
        "--url",
        help="Authorized target URL for HTTP headers, cookies, and TLS check (e.g. http://127.0.0.1:8088)",
    )
    parser.add_argument(
        "--db",
        default="data/baselines.db",
        help="SQLite baseline database path (default: data/baselines.db)",
    )
    parser.add_argument(
        "--out-dir",
        default="reports",
        help="Output directory for Markdown & JSON reports (default: reports)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=8,
        help="Network timeout in seconds (default: 8)",
    )
    args = parser.parse_args()

    if not args.xml and not args.url:
        parser.error("Provide at least one input: --xml <nmap.xml> and/or --url <http(s)://target>")

    results = {
        "baseline_diff": None,
        "tls": None,
        "http": None,
    }
    label = "target"

    if args.xml:
        xml_path = Path(args.xml)
        if not xml_path.exists():
            raise SystemExit(f"[!] XML file not found: {xml_path}")
        snapshot = parse_nmap_xml(xml_path)
        results["baseline_diff"] = save_and_diff(snapshot, Path(args.db))
        label = snapshot["label"]

    if args.url:
        url = args.url if args.url.startswith(("http://", "https://")) else f"https://{args.url}"
        http_res = audit_http_headers_and_cookies(url, timeout=args.timeout)
        results["http"] = http_res
        if url.startswith("https://") and http_res.get("hostname"):
            results["tls"] = check_tls(
                http_res["hostname"],
                port=http_res.get("port") or 443,
                timeout=args.timeout,
            )
        if label == "target" and http_res.get("hostname"):
            label = http_res["hostname"]

    md_text = build_markdown_report(label, results)
    md_path, json_path = save_reports(label, results, md_text, Path(args.out_dir))

    print(md_text)
    print(f"[+] Markdown report saved: {md_path}")
    print(f"[+] JSON report saved:     {json_path}")


if __name__ == "__main__":
    main()
