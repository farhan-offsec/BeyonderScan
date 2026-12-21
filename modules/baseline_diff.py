"""
baseline_diff — Parses authorized Nmap XML output, stores historical snapshots
in SQLite, and highlights NEW / CLOSED / CHANGED ports & services.
"""

import datetime
import json
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path


def parse_nmap_xml(xml_path: Path) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts = {}

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue
        addr_el = host.find("address[@addrtype='ipv4']") or host.find("address")
        if addr_el is None:
            continue
        ip = addr_el.attrib.get("addr", "unknown")
        ports = {}
        ports_el = host.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                state_el = p.find("state")
                state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                if state != "open":
                    continue
                port_key = f"{p.attrib.get('portid')}/{p.attrib.get('protocol', 'tcp')}"
                svc_el = p.find("service")
                svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
                product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                detail = " ".join(x for x in (product, version) if x).strip()
                ports[port_key] = {"service": svc_name, "version": detail}
        hosts[ip] = ports

    label = next(iter(hosts.keys()), xml_path.stem) if len(hosts) == 1 else f"network_{len(hosts)}_hosts"
    return {
        "label": label,
        "source_file": str(xml_path.name),
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "hosts": hosts,
    }


def _init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            source_file TEXT,
            payload_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def save_and_diff(snapshot: dict, db_path: Path) -> dict:
    conn = _init_db(db_path)
    label = snapshot["label"]
    row = conn.execute(
        "SELECT timestamp_utc, payload_json FROM snapshots WHERE label = ? ORDER BY id DESC LIMIT 1",
        (label,),
    ).fetchone()

    diff = {
        "label": label,
        "has_previous": row is not None,
        "previous_timestamp": row[0] if row else None,
        "current_timestamp": snapshot["timestamp_utc"],
        "source_file": snapshot["source_file"],
        "hosts_summary": snapshot["hosts"],
        "new_ports": [],
        "closed_ports": [],
        "changed_services": [],
    }

    if row is not None:
        prev_hosts = json.loads(row[1])
        curr_hosts = snapshot["hosts"]
        all_ips = sorted(set(prev_hosts.keys()) | set(curr_hosts.keys()))

        for ip in all_ips:
            prev_p = prev_hosts.get(ip, {})
            curr_p = curr_hosts.get(ip, {})

            for port_key in sorted(set(curr_p.keys()) - set(prev_p.keys())):
                info = curr_p[port_key]
                diff["new_ports"].append({
                    "ip": ip,
                    "port": port_key,
                    "service": info["service"],
                    "version": info["version"],
                    "impact": "Unexpected open port expands attack surface (verify if required).",
                    "fix": "Confirm ownership; block via firewall/security group if not needed.",
                })

            for port_key in sorted(set(prev_p.keys()) - set(curr_p.keys())):
                info = prev_p[port_key]
                diff["closed_ports"].append({
                    "ip": ip,
                    "port": port_key,
                    "service": info["service"],
                    "version": info["version"],
                })

            for port_key in sorted(set(prev_p.keys()) & set(curr_p.keys())):
                old_i, new_i = prev_p[port_key], curr_p[port_key]
                if old_i != new_i:
                    diff["changed_services"].append({
                        "ip": ip,
                        "port": port_key,
                        "old": f"{old_i['service']} {old_i['version']}".strip(),
                        "new": f"{new_i['service']} {new_i['version']}".strip(),
                        "impact": "Service banner/version changed since previous baseline.",
                        "fix": "Verify patch level and confirm change was authorized.",
                    })

    conn.execute(
        "INSERT INTO snapshots (label, timestamp_utc, source_file, payload_json) VALUES (?, ?, ?, ?)",
        (label, snapshot["timestamp_utc"], snapshot["source_file"], json.dumps(snapshot["hosts"])),
    )
    conn.commit()
    conn.close()
    return diff
