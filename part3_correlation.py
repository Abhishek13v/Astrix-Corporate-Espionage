"""Part 3: Correlation & Timeline Builder.

Groups flagged events by Employee / IP / Device / Confidential Sales Asset
using entity-graph clustering and builds a chronological attack/leak chain
linking all 4 focus areas:
  1. Auth / VPN Logs
  2. File / Internal Activity Logs
  3. Emails
  4. Network / Proxy Flows
"""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH, db_session, row_to_dict
from .part1_ingestion import SOURCE_LABELS, utc_now_iso

STAGE_MAP = {
    "auth_vpn": ("Stage 1: Auth / VPN Access", 1),
    "file_activity": ("Stage 2: Confidential File Activity", 2),
    "email": ("Stage 3: Email / Phishing / Forward", 3),
    "network_proxy": ("Stage 4: Network / Proxy Exfiltration", 4),
}


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _severity_from_risk(risk_100: float, area_count: int) -> str:
    if risk_100 >= 80 or (risk_100 >= 68 and area_count >= 3):
        return "CRITICAL"
    if risk_100 >= 60:
        return "HIGH"
    if risk_100 >= 40:
        return "MEDIUM"
    return "LOW"


def build_correlated_cases(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Cluster flagged events by shared entities and construct chronological attack/leak chains."""
    with db_session(db_path) as conn:
        flagged = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM normalized_events WHERE is_flagged = 1 ORDER BY timestamp ASC"
            ).fetchall()
        ]
        all_events = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM normalized_events ORDER BY timestamp ASC"
            ).fetchall()
        ]

        conn.execute("UPDATE normalized_events SET case_id = NULL")
        conn.execute("DELETE FROM correlated_cases")

        if not flagged:
            return []

        uf = _UnionFind(len(flagged))
        entity_buckets: dict[str, list[int]] = defaultdict(list)

        for idx, ev in enumerate(flagged):
            emp = (ev.get("employee") or "").strip().lower()
            if emp and emp != "unknown_user":
                entity_buckets[f"emp:{emp}"].append(idx)
            dev = (ev.get("device_id") or "").strip().lower()
            if dev:
                entity_buckets[f"dev:{dev}"].append(idx)
            ip = (ev.get("src_ip") or "").strip()
            if ip:
                entity_buckets[f"ip:{ip}"].append(idx)
            asset = (ev.get("asset_name") or "").strip().lower()
            if asset and ev.get("asset_classification") == "CONFIDENTIAL_SALES":
                entity_buckets[f"asset:{asset}"].append(idx)

        for indices in entity_buckets.values():
            first = indices[0]
            for other in indices[1:]:
                uf.union(first, other)

        clusters: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for idx, ev in enumerate(flagged):
            clusters[uf.find(idx)].append(ev)

        created_cases: list[dict[str, Any]] = []
        now_iso = utc_now_iso()

        # Sort clusters by max score descending so Case IDs reflect priority
        sorted_clusters = sorted(
            clusters.values(),
            key=lambda grp: (
                len({e["source_type"] for e in grp}),
                max(e["composite_score"] for e in grp),
                len(grp),
            ),
            reverse=True,
        )

        for c_idx, grp in enumerate(sorted_clusters, start=1):
            grp.sort(key=lambda e: e["timestamp"])
            case_id = f"CASE-{c_idx:03d}"

            employees = sorted({e["employee"] for e in grp if e.get("employee") and e["employee"] != "unknown_user"})
            ips = sorted({e["src_ip"] for e in grp if e.get("src_ip")})
            devices = sorted({e["device_id"] for e in grp if e.get("device_id")})
            sales_assets = sorted(
                {
                    e["asset_name"]
                    for e in grp
                    if e.get("asset_name") and e.get("asset_classification") == "CONFIDENTIAL_SALES"
                }
            )
            external_domains = sorted({e["external_domain"] for e in grp if e.get("external_domain")})
            focus_areas = sorted(
                {e["source_type"] for e in grp},
                key=lambda s: STAGE_MAP.get(s, (s, 99))[1],
            )

            primary_emp = employees[0] if employees else "unknown_user"

            # Pull contextual events for the same employees/assets within the incident window
            related_events = [
                ev
                for ev in all_events
                if (ev.get("employee") in employees)
                or (ev.get("device_id") and ev.get("device_id") in devices)
                or (ev.get("asset_name") and ev.get("asset_name") in sales_assets)
            ]

            avg_score = sum(e["composite_score"] for e in grp) / len(grp)
            peak_score = max(e["composite_score"] for e in grp)
            coverage_bonus = 0.06 * max(0, len(focus_areas) - 1)
            risk_100 = round(min(99.5, (0.58 * peak_score + 0.42 * avg_score + coverage_bonus) * 100), 1)
            severity = _severity_from_risk(risk_100, len(focus_areas))

            # Build chronological attack/leak chain across the 4 focus areas
            attack_chain: list[dict[str, Any]] = []
            for step_num, ev in enumerate(grp, start=1):
                stage_label, stage_order = STAGE_MAP.get(ev["source_type"], ("Activity", 99))
                reasons = (
                    ev.get("rule_triggers", [])
                    + ev.get("ml_reasons", [])
                    + ev.get("nlp_reasons", [])
                )
                attack_chain.append(
                    {
                        "step": step_num,
                        "event_id": ev["id"],
                        "timestamp": ev["timestamp"],
                        "source_type": ev["source_type"],
                        "source_label": SOURCE_LABELS.get(ev["source_type"], ev["source_type"]),
                        "stage": stage_label,
                        "stage_order": stage_order,
                        "employee": ev["employee"],
                        "src_ip": ev.get("src_ip") or "",
                        "device_id": ev.get("device_id") or "",
                        "asset_name": ev.get("asset_name") or "",
                        "action": ev["action"],
                        "status": ev["status"],
                        "external_domain": ev.get("external_domain") or "",
                        "bytes_transferred": ev.get("bytes_transferred") or 0,
                        "composite_score": ev["composite_score"],
                        "severity": ev["severity"],
                        "indicators": reasons[:5],
                    }
                )

            area_names = [SOURCE_LABELS.get(a, a) for a in focus_areas]
            title_target = sales_assets[0] if sales_assets else (external_domains[0] if external_domains else "Suspicious Activity")
            title = f"{primary_emp} — {title_target}"
            summary = (
                f"Correlated {len(grp)} flagged events across {len(focus_areas)}/4 focus areas "
                f"({', '.join(area_names)}) involving employee(s) {', '.join(employees) or 'unknown'}, "
                f"IP(s) {', '.join(ips) or 'N/A'}, device(s) {', '.join(devices) or 'N/A'}. "
                f"Confidential sales assets touched: {', '.join(sales_assets) or 'None'}. "
                f"External destinations: {', '.join(external_domains) or 'None'}."
            )

            entities = {
                "employees": employees,
                "ips": ips,
                "devices": devices,
                "confidential_sales_assets": sales_assets,
                "external_domains": external_domains,
            }

            case_record = {
                "id": case_id,
                "title": title,
                "primary_employee": primary_emp,
                "risk_score": risk_100,
                "severity": severity,
                "status": "OPEN",
                "focus_areas": focus_areas,
                "entities": entities,
                "attack_chain": attack_chain,
                "summary": summary,
                "event_count": len(related_events),
                "flagged_count": len(grp),
                "first_seen": grp[0]["timestamp"],
                "last_seen": grp[-1]["timestamp"],
                "created_at": now_iso,
            }

            conn.execute(
                """
                INSERT INTO correlated_cases (
                    id, title, primary_employee, risk_score, severity, status,
                    focus_areas_json, entities_json, attack_chain_json, summary,
                    event_count, flagged_count, first_seen, last_seen, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    title,
                    primary_emp,
                    risk_100,
                    severity,
                    "OPEN",
                    json.dumps(focus_areas),
                    json.dumps(entities),
                    json.dumps(attack_chain),
                    summary,
                    len(related_events),
                    len(grp),
                    grp[0]["timestamp"],
                    grp[-1]["timestamp"],
                    now_iso,
                ),
            )

            # Link flagged events (and their direct entity context) to this case
            flagged_ids = [(case_id, e["id"]) for e in grp]
            conn.executemany("UPDATE normalized_events SET case_id = ? WHERE id = ?", flagged_ids)
            created_cases.append(case_record)

    return created_cases


def list_cases(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return all correlated cases ordered by risk score descending."""
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM correlated_cases ORDER BY risk_score DESC, first_seen ASC"
        ).fetchall()
    return [row_to_dict(r) for r in rows if r is not None]


def get_case_detail(case_id: str, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Return full case details plus all linked timeline events."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM correlated_cases WHERE id = ?", (case_id,)).fetchone()
        if not row:
            return None
        case_data = row_to_dict(row)
        assert case_data is not None
        employees = case_data.get("entities", {}).get("employees", [])
        if employees:
            placeholders = ",".join("?" for _ in employees)
            events = [
                row_to_dict(er)
                for er in conn.execute(
                    f"""
                    SELECT * FROM normalized_events
                    WHERE case_id = ? OR employee IN ({placeholders})
                    ORDER BY timestamp ASC
                    """,
                    [case_id, *employees],
                ).fetchall()
            ]
        else:
            events = [
                row_to_dict(er)
                for er in conn.execute(
                    "SELECT * FROM normalized_events WHERE case_id = ? ORDER BY timestamp ASC",
                    (case_id,),
                ).fetchall()
            ]
        case_data["timeline_events"] = events
    return case_data
