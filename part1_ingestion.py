"""Part 1: Ingestion & Evidence Integrity API.

Computes SHA-256 hashes per uploaded file, maintains a hash-chained
tamper-evident audit trail, and parses/normalizes Emails, Auth/VPN logs,
Network/Proxy flows, and File/Internal activity logs into a unified schema.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH, db_session, row_to_dict

SOURCE_TYPES = ("email", "auth_vpn", "network_proxy", "file_activity")

SOURCE_LABELS = {
    "email": "Emails",
    "auth_vpn": "Auth / VPN Logs",
    "network_proxy": "Network / Proxy Flows",
    "file_activity": "File / Internal Activity Logs",
}

SENSITIVE_ASSET_KEYWORDS = (
    "sales",
    "q4",
    "q3",
    "pipeline",
    "pricing",
    "forecast",
    "crm",
    "customer",
    "enterprise",
    "revenue",
    "deal",
    "contract",
    "confidential",
    "nda",
    "arr",
    "lead",
    "prospect",
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def compute_sha256(raw_bytes: bytes) -> str:
    """Compute hex SHA-256 digest of raw evidence bytes."""
    return hashlib.sha256(raw_bytes).hexdigest()


def _normalize_timestamp(value: Any) -> str:
    """Normalize diverse timestamp formats into ISO-8601 UTC."""
    if not value:
        return utc_now_iso()
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in (
        None,
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(text)
            else:
                dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        except ValueError:
            continue
    return utc_now_iso()


def _normalize_employee(raw: dict[str, Any]) -> str:
    """Extract and canonicalize employee identifier across varied log field names."""
    for key in (
        "employee",
        "user",
        "username",
        "actor",
        "sender",
        "from",
        "from_user",
        "account",
        "principal",
    ):
        val = raw.get(key)
        if val:
            text = str(val).strip().lower()
            if "@" in text and text.endswith("@company.internal"):
                return text.split("@", 1)[0]
            if "@" in text and not key.startswith("sender"):
                return text
            if "@" in text and key in ("sender", "from", "from_user"):
                local, domain = text.split("@", 1)
                if "company" in domain or "corp" in domain or "acme" in domain:
                    return local
            return text
    return "unknown_user"


def _infer_source_type(filename: str, sample_records: list[dict[str, Any]], explicit: str | None) -> str:
    """Determine which of the 4 focus areas a log file belongs to."""
    if explicit and explicit in SOURCE_TYPES:
        return explicit
    fname = filename.lower()
    if "email" in fname or "mail" in fname or "smtp" in fname:
        return "email"
    if "auth" in fname or "vpn" in fname or "login" in fname or "sso" in fname:
        return "auth_vpn"
    if "proxy" in fname or "net" in fname or "flow" in fname or "firewall" in fname:
        return "network_proxy"
    if "file" in fname or "dlp" in fname or "sharepoint" in fname or "drive" in fname:
        return "file_activity"

    if sample_records:
        keys = {k.lower() for rec in sample_records[:5] for k in rec.keys()}
        if keys & {"subject", "email_subject", "recipients", "to", "body"}:
            return "email"
        if keys & {"auth_method", "vpn_gateway", "login_result", "mfa_status"}:
            return "auth_vpn"
        if keys & {"dest_ip", "dst_ip", "bytes_out", "proxy_action", "url", "domain"}:
            return "network_proxy"
        if keys & {"file_path", "filename", "file_name", "asset_name", "operation"}:
            return "file_activity"
    return "file_activity"


def _parse_kv_line(line: str) -> dict[str, Any]:
    """Parse key=value or syslog-style lines into a dictionary."""
    record: dict[str, Any] = {}
    ts_match = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$", line)
    rest = line
    if ts_match:
        record["timestamp"] = ts_match.group(1)
        rest = ts_match.group(2)

    pairs = re.findall(r'(\w+)=("([^"]*)"|(\S+))', rest)
    for key, _, quoted, bare in pairs:
        record[key] = quoted if quoted != "" else bare
    if not record:
        record["message"] = line
    return record


def parse_raw_records(raw_bytes: bytes, filename: str) -> tuple[str, list[dict[str, Any]]]:
    """Parse JSON, JSONL, CSV, or KV/syslog bytes into raw record dicts."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return "empty", []

    lower_name = filename.lower()
    # 1. Try JSON array / object wrapper
    if lower_name.endswith(".json") or text.startswith("[") or text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return "json", [r if isinstance(r, dict) else {"message": str(r)} for r in parsed]
            if isinstance(parsed, dict):
                for wrapper in ("records", "events", "logs", "data", "items"):
                    if isinstance(parsed.get(wrapper), list):
                        return "json", [
                            r if isinstance(r, dict) else {"message": str(r)} for r in parsed[wrapper]
                        ]
                return "json", [parsed]
        except json.JSONDecodeError:
            pass

    # 2. Try JSONL (one JSON object per line)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines and lines[0].startswith("{"):
        jsonl_records: list[dict[str, Any]] = []
        valid_jsonl = True
        for ln in lines:
            try:
                obj = json.loads(ln)
                jsonl_records.append(obj if isinstance(obj, dict) else {"message": str(obj)})
            except json.JSONDecodeError:
                valid_jsonl = False
                break
        if valid_jsonl and jsonl_records:
            return "jsonl", jsonl_records

    # 3. Try CSV
    if lower_name.endswith(".csv") or ("," in lines[0] and "=" not in lines[0]):
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames and len(reader.fieldnames) >= 2:
            rows = [{k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k} for row in reader]
            if rows:
                return "csv", rows

    # 4. Fallback KV / Syslog text
    return "syslog", [_parse_kv_line(ln) for ln in lines]


def _extract_domain(value: str | None) -> str:
    """Extract domain from email address or URL."""
    if not value:
        return ""
    text = str(value).strip().lower()
    if "@" in text and "://" not in text:
        parts = text.split("@", 1)
        return parts[1].split(",")[0].strip().strip(">")
    match = re.search(r"https?://([^/:?\s]+)", text)
    if match:
        return match.group(1)
    if "." in text and " " not in text and "/" not in text:
        return text
    return ""


def _to_int(value: Any, default: int = 0) -> int:
    """Safely convert numeric string/number to int."""
    if value is None or value == "":
        return default
    try:
        return int(float(str(value).replace(",", "").strip()))
    except (ValueError, TypeError):
        return default


def normalize_record(
    raw: dict[str, Any],
    source_type: str,
    evidence_id: str,
) -> dict[str, Any]:
    """Normalize a single parsed record from any of the 4 sources into the Unified Event Schema."""
    timestamp = _normalize_timestamp(
        raw.get("timestamp") or raw.get("time") or raw.get("event_time") or raw.get("date")
    )
    employee = _normalize_employee(raw)
    src_ip = str(raw.get("src_ip") or raw.get("source_ip") or raw.get("client_ip") or raw.get("ip") or "").strip()
    dest_ip = str(raw.get("dest_ip") or raw.get("dst_ip") or raw.get("remote_ip") or "").strip()
    device_id = str(raw.get("device_id") or raw.get("host") or raw.get("hostname") or raw.get("workstation") or "").strip()

    asset_name = str(
        raw.get("asset_name")
        or raw.get("file_name")
        or raw.get("filename")
        or raw.get("resource")
        or raw.get("attachment")
        or ""
    ).strip()
    url_or_path = str(
        raw.get("url")
        or raw.get("file_path")
        or raw.get("path")
        or raw.get("url_or_path")
        or asset_name
        or ""
    ).strip()

    classification = str(raw.get("classification") or raw.get("sensitivity") or "").strip().upper()
    combined_asset_text = f"{asset_name} {url_or_path}".lower()
    if not classification:
        if any(kw in combined_asset_text for kw in SENSITIVE_ASSET_KEYWORDS):
            classification = "CONFIDENTIAL_SALES"
        else:
            classification = "INTERNAL"

    action = str(
        raw.get("action")
        or raw.get("event_type")
        or raw.get("operation")
        or raw.get("method")
        or ("email_send" if source_type == "email" else "activity")
    ).strip().lower()
    status = str(raw.get("status") or raw.get("result") or raw.get("outcome") or "success").strip().lower()

    bytes_transferred = _to_int(
        raw.get("bytes_transferred")
        or raw.get("bytes_out")
        or raw.get("bytes")
        or raw.get("size_bytes")
        or raw.get("file_size")
        or 0
    )

    email_subject = str(raw.get("subject") or raw.get("email_subject") or "").strip()
    email_body = str(raw.get("body") or raw.get("email_body") or raw.get("snippet") or raw.get("message") or "").strip()
    email_recipients = str(
        raw.get("recipients") or raw.get("to") or raw.get("recipient") or raw.get("email_recipients") or ""
    ).strip()

    external_domain = str(raw.get("external_domain") or raw.get("domain") or "").strip().lower()
    if not external_domain:
        if email_recipients:
            for addr in re.split(r"[;,]", email_recipients):
                dom = _extract_domain(addr)
                if dom and "company" not in dom and "corp" not in dom and "acme" not in dom:
                    external_domain = dom
                    break
        if not external_domain and url_or_path:
            external_domain = _extract_domain(url_or_path)

    return {
        "id": f"evt-{uuid.uuid4().hex[:12]}",
        "evidence_id": evidence_id,
        "source_type": source_type,
        "timestamp": timestamp,
        "employee": employee,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "device_id": device_id,
        "asset_name": asset_name,
        "asset_classification": classification,
        "action": action,
        "status": status,
        "bytes_transferred": bytes_transferred,
        "external_domain": external_domain,
        "email_subject": email_subject,
        "email_body": email_body,
        "email_recipients": email_recipients,
        "url_or_path": url_or_path,
        "raw_json": json.dumps(raw, ensure_ascii=False),
    }


def _append_audit_entry(
    conn: Any,
    evidence_id: str | None,
    action: str,
    actor: str,
    details: dict[str, Any],
) -> tuple[str, str]:
    """Append a tamper-evident hash-chained audit trail entry."""
    last = conn.execute("SELECT entry_hash FROM audit_trail ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else "GENESIS_00000000000000000000000000000000"
    created_at = utc_now_iso()
    details_json = json.dumps(details, sort_keys=True, ensure_ascii=False)
    payload = f"{prev_hash}|{evidence_id or ''}|{action}|{actor}|{details_json}|{created_at}"
    entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    conn.execute(
        """
        INSERT INTO audit_trail (evidence_id, action, actor, details_json, prev_hash, entry_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (evidence_id, action, actor, details_json, prev_hash, entry_hash, created_at),
    )
    return prev_hash, entry_hash


def ingest_file(
    filename: str,
    raw_bytes: bytes,
    source_type: str | None = None,
    actor: str = "investigator",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Ingest a log file: hash SHA-256, record audit trail, parse and normalize events."""
    if not raw_bytes:
        raise ValueError(f"Uploaded file '{filename}' is empty.")

    sha256_hex = compute_sha256(raw_bytes)
    file_format, raw_records = parse_raw_records(raw_bytes, filename)
    resolved_source = _infer_source_type(filename, raw_records, source_type)

    evidence_id = f"evi-{uuid.uuid4().hex[:10]}"
    now_iso = utc_now_iso()

    normalized_rows = [
        normalize_record(rec, resolved_source, evidence_id)
        for rec in raw_records
    ]

    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id, filename, sha256 FROM evidence_files WHERE sha256 = ?",
            (sha256_hex,),
        ).fetchone()

        prev_hash, entry_hash = _append_audit_entry(
            conn,
            evidence_id=evidence_id,
            action="EVIDENCE_INGESTED",
            actor=actor,
            details={
                "filename": filename,
                "source_type": resolved_source,
                "file_format": file_format,
                "size_bytes": len(raw_bytes),
                "sha256": sha256_hex,
                "record_count": len(normalized_rows),
                "duplicate_of": existing["id"] if existing else None,
            },
        )

        conn.execute(
            """
            INSERT INTO evidence_files (
                id, filename, source_type, file_format, size_bytes, sha256,
                previous_audit_hash, audit_chain_hash, record_count,
                uploaded_at, raw_content, integrity_status, last_verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED', ?)
            """,
            (
                evidence_id,
                filename,
                resolved_source,
                file_format,
                len(raw_bytes),
                sha256_hex,
                prev_hash,
                entry_hash,
                len(normalized_rows),
                now_iso,
                raw_bytes,
                now_iso,
            ),
        )

        conn.executemany(
            """
            INSERT INTO normalized_events (
                id, evidence_id, source_type, timestamp, employee, src_ip, dest_ip,
                device_id, asset_name, asset_classification, action, status,
                bytes_transferred, external_domain, email_subject, email_body,
                email_recipients, url_or_path, raw_json
            ) VALUES (
                :id, :evidence_id, :source_type, :timestamp, :employee, :src_ip, :dest_ip,
                :device_id, :asset_name, :asset_classification, :action, :status,
                :bytes_transferred, :external_domain, :email_subject, :email_body,
                :email_recipients, :url_or_path, :raw_json
            )
            """,
            normalized_rows,
        )

    return {
        "evidence_id": evidence_id,
        "filename": filename,
        "source_type": resolved_source,
        "source_label": SOURCE_LABELS.get(resolved_source, resolved_source),
        "file_format": file_format,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hex,
        "audit_chain_hash": entry_hash,
        "record_count": len(normalized_rows),
        "duplicate_detected": bool(existing),
        "uploaded_at": now_iso,
    }


def list_evidence(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return all uploaded evidence metadata and the tamper-evident audit trail."""
    with db_session(db_path) as conn:
        files = [
            row_to_dict(r)
            for r in conn.execute(
                """
                SELECT id, filename, source_type, file_format, size_bytes, sha256,
                       previous_audit_hash, audit_chain_hash, record_count,
                       uploaded_at, integrity_status, last_verified_at
                FROM evidence_files
                ORDER BY uploaded_at DESC
                """
            ).fetchall()
        ]
        trail = [
            row_to_dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_trail ORDER BY seq DESC LIMIT 100"
            ).fetchall()
        ]
    return {"files": files, "audit_trail": trail}


def verify_all_evidence(
    actor: str = "investigator",
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Recompute SHA-256 on stored raw evidence and verify the hash-chained audit trail."""
    now_iso = utc_now_iso()
    file_results: list[dict[str, Any]] = []
    chain_valid = True
    broken_seq: int | None = None

    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT id, filename, sha256, raw_content FROM evidence_files ORDER BY uploaded_at ASC"
        ).fetchall()

        for row in rows:
            recomputed = compute_sha256(row["raw_content"])
            status = "VERIFIED" if recomputed == row["sha256"] else "TAMPERED"
            conn.execute(
                "UPDATE evidence_files SET integrity_status = ?, last_verified_at = ? WHERE id = ?",
                (status, now_iso, row["id"]),
            )
            file_results.append(
                {
                    "id": row["id"],
                    "filename": row["filename"],
                    "expected_sha256": row["sha256"],
                    "computed_sha256": recomputed,
                    "status": status,
                }
            )

        audit_rows = conn.execute("SELECT * FROM audit_trail ORDER BY seq ASC").fetchall()
        expected_prev = "GENESIS_00000000000000000000000000000000"
        for arow in audit_rows:
            payload = (
                f"{expected_prev}|{arow['evidence_id'] or ''}|{arow['action']}|"
                f"{arow['actor']}|{arow['details_json']}|{arow['created_at']}"
            )
            recomputed_entry = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if arow["prev_hash"] != expected_prev or arow["entry_hash"] != recomputed_entry:
                chain_valid = False
                broken_seq = arow["seq"]
                break
            expected_prev = arow["entry_hash"]

        _append_audit_entry(
            conn,
            evidence_id=None,
            action="INTEGRITY_VERIFICATION",
            actor=actor,
            details={
                "files_checked": len(file_results),
                "all_files_valid": all(f["status"] == "VERIFIED" for f in file_results),
                "audit_chain_valid": chain_valid,
            },
        )

    return {
        "verified_at": now_iso,
        "files": file_results,
        "all_files_valid": all(f["status"] == "VERIFIED" for f in file_results),
        "audit_chain_valid": chain_valid,
        "broken_audit_seq": broken_seq,
    }
