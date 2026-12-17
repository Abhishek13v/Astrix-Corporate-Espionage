"""Part 2: Detection & Scoring Engine (Async Workers).

Executes asynchronous background detection jobs combining:
- Rule-Based Checks (off-hours, failed logins, bulk sales downloads, external forwards, risky uploads)
- ML Behavioral Anomaly Scorer (NumPy SVD/PCA subspace reconstruction error + robust Z-score)
- NLP Phishing & Insider-Leak Text Scorer (TF-IDF cosine + weighted threat lexicon)
"""

from __future__ import annotations

import json
import math
import re
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np

from .db import DEFAULT_DB_PATH, db_session, row_to_dict
from .part1_ingestion import utc_now_iso

_WORKER_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="detect-worker")

EXTERNAL_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "proton.me",
    "protonmail.com",
    "icloud.com",
    "tutanota.com",
    "anonmail.org",
    "mailinator.com",
}

RISKY_UPLOAD_DOMAINS = {
    "mega.nz",
    "wetransfer.com",
    "pastebin.com",
    "anonfiles.com",
    "dropbox.com",
    "drive.google.com",
    "mediafire.com",
    "sendspace.com",
}

COMPETITOR_KEYWORDS = ("competitor", "rival", "stealth", "recruit", "broker")

# Prototype corpus for NLP TF-IDF similarity scoring (phishing + insider exfiltration language)
THREAT_NLP_PROTOTYPES = [
    "urgent verify your corporate credentials password reset immediately suspended account",
    "confidential q4 sales pipeline customer pricing export attached send to personal gmail",
    "off the record delete after reading download archive mega transfer competitor offer",
    "invoice wire transfer urgent executive approval bypass security token",
    "enterprise account list arr forecast spreadsheet backup external drive",
]

NLP_SIGNAL_WEIGHTS: list[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"\b(urgent|immediately|suspended|expire|action required|verify now)\b", re.I), 0.22, "Urgency / pressure phrasing"),
    (re.compile(r"\b(password|credential|mfa|token|sso|login|reset)\b", re.I), 0.20, "Credential harvesting indicator"),
    (re.compile(r"\b(confidential|nda|do not share|off the record|delete after)\b", re.I), 0.24, "Secrecy / anti-forensic phrasing"),
    (re.compile(r"\b(sales|pipeline|pricing|forecast|customer list|arr|contract|deal)\b", re.I), 0.18, "Confidential sales asset reference"),
    (re.compile(r"\b(personal email|gmail|proton|mega|wetransfer|zip|archive|export|backup)\b", re.I), 0.24, "External exfiltration channel reference"),
    (re.compile(r"https?://[^\s]*?(login|verify|secure|update|bit\.ly|tinyurl)", re.I), 0.25, "Suspicious verification/shortened URL"),
]


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]{2,}", text.lower())


def _parse_iso(ts: str) -> datetime:
    cleaned = ts.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return datetime.utcnow()


def _score_nlp_text(event: dict[str, Any]) -> tuple[float, list[str]]:
    """Score email/text fields using TF-IDF cosine similarity + weighted threat signals."""
    combined = " ".join(
        filter(
            None,
            [
                event.get("email_subject", ""),
                event.get("email_body", ""),
                event.get("url_or_path", ""),
                event.get("asset_name", ""),
                event.get("email_recipients", ""),
            ],
        )
    ).strip()

    if not combined:
        return 0.0, []

    reasons: list[str] = []
    lex_score = 0.0
    for pattern, weight, label in NLP_SIGNAL_WEIGHTS:
        if pattern.search(combined):
            lex_score += weight
            reasons.append(label)

    # Lightweight TF-IDF cosine similarity against threat prototypes
    docs = THREAT_NLP_PROTOTYPES + [combined]
    tokenized_docs = [_tokenize(d) for d in docs]
    vocab: dict[str, int] = {}
    for tokens in tokenized_docs:
        for tok in tokens:
            if tok not in vocab:
                vocab[tok] = len(vocab)

    if not vocab:
        return min(1.0, round(lex_score, 3)), reasons

    n_docs = len(tokenized_docs)
    df = np.zeros(len(vocab), dtype=np.float64)
    for tokens in tokenized_docs:
        for tok in set(tokens):
            df[vocab[tok]] += 1.0
    idf = np.log((1.0 + n_docs) / (1.0 + df)) + 1.0

    vectors = np.zeros((n_docs, len(vocab)), dtype=np.float64)
    for i, tokens in enumerate(tokenized_docs):
        if not tokens:
            continue
        for tok in tokens:
            vectors[i, vocab[tok]] += 1.0
        vectors[i] = (vectors[i] / len(tokens)) * idf
        norm = np.linalg.norm(vectors[i])
        if norm > 0:
            vectors[i] /= norm

    target_vec = vectors[-1]
    proto_sims = vectors[:-1] @ target_vec
    max_sim = float(np.max(proto_sims)) if proto_sims.size else 0.0

    if max_sim >= 0.16:
        reasons.append(f"TF-IDF semantic match ({max_sim:.2f})")

    nlp_score = min(1.0, 0.65 * min(1.0, lex_score) + 0.55 * min(1.0, max_sim * 1.6))
    return round(float(nlp_score), 3), reasons


def _evaluate_rules(events: list[dict[str, Any]]) -> dict[str, tuple[float, list[str]]]:
    """Run deterministic rule-based checks across all normalized events."""
    # Precompute failed login bursts and bulk sales downloads per employee
    failed_by_user: dict[str, list[datetime]] = defaultdict(list)
    sales_dl_by_user: dict[str, list[datetime]] = defaultdict(list)

    for ev in events:
        dt = _parse_iso(ev["timestamp"])
        act = ev["action"]
        st = ev["status"]
        if ev["source_type"] == "auth_vpn" and ("fail" in st or "deny" in st or "invalid" in st or "fail" in act):
            failed_by_user[ev["employee"]].append(dt)
        if ev["source_type"] == "file_activity" and ev["asset_classification"] == "CONFIDENTIAL_SALES":
            if any(k in act for k in ("download", "export", "copy", "archive", "read", "zip")):
                sales_dl_by_user[ev["employee"]].append(dt)

    results: dict[str, tuple[float, list[str]]] = {}
    for ev in events:
        triggers: list[str] = []
        score = 0.0
        dt = _parse_iso(ev["timestamp"])
        hour = dt.hour
        weekday = dt.weekday()  # 5=Sat, 6=Sun
        emp = ev["employee"]
        ext_dom = (ev.get("external_domain") or "").lower()
        act = ev["action"]
        st = ev["status"]
        bytes_tx = int(ev.get("bytes_transferred") or 0)
        is_sales = ev.get("asset_classification") == "CONFIDENTIAL_SALES"

        # Rule 1: Off-hours / Weekend activity
        if hour < 7 or hour >= 20 or weekday >= 5:
            if ev["source_type"] in ("auth_vpn", "file_activity", "network_proxy") or ext_dom:
                score += 0.25
                triggers.append(f"Off-hours activity ({dt.strftime('%H:%M UTC')})")

        # Rule 2: Failed login / Brute-force burst
        if ev["source_type"] == "auth_vpn" and ("fail" in st or "deny" in st or "invalid" in st):
            score += 0.25
            triggers.append("Failed authentication attempt")
            burst_count = sum(1 for t in failed_by_user[emp] if abs((dt - t).total_seconds()) <= 1800)
            if burst_count >= 3:
                score += 0.30
                triggers.append(f"Failed login burst ({burst_count} attempts in 30m)")

        # Rule 3: Bulk confidential sales download / export
        if is_sales and ev["source_type"] == "file_activity":
            if any(k in act for k in ("download", "export", "copy", "archive", "zip")):
                score += 0.28
                triggers.append("Confidential sales asset download/export")
                dl_count = sum(1 for t in sales_dl_by_user[emp] if abs((dt - t).total_seconds()) <= 3600)
                if dl_count >= 3 or bytes_tx >= 15_000_000:
                    score += 0.32
                    triggers.append(f"Bulk sales extraction ({dl_count} files / {bytes_tx // 1_000_000} MB)")

        # Rule 4: External email forward / personal webmail exfiltration
        if ev["source_type"] == "email":
            is_ext = bool(ext_dom) and "company" not in ext_dom and "corp" not in ext_dom
            if is_ext and (
                ext_dom in EXTERNAL_WEBMAIL_DOMAINS
                or any(c in ext_dom for c in COMPETITOR_KEYWORDS)
                or "forward" in act
            ):
                score += 0.35
                triggers.append(f"External email to {ext_dom}")
                if is_sales or bytes_tx >= 1_000_000:
                    score += 0.35
                    triggers.append("Confidential sales attachment sent externally")

        # Rule 5: Risky external proxy upload / cloud storage exfiltration
        if ev["source_type"] == "network_proxy":
            if any(dom in ext_dom for dom in RISKY_UPLOAD_DOMAINS) or any(c in ext_dom for c in COMPETITOR_KEYWORDS):
                score += 0.40
                triggers.append(f"Unapproved external transfer destination ({ext_dom})")
            if bytes_tx >= 10_000_000 and ("upload" in act or "post" in act or "put" in act or "exfil" in act):
                score += 0.35
                triggers.append(f"High-volume outbound proxy transfer ({bytes_tx / 1_000_000:.1f} MB)")

        # Rule 6: Suspicious auth geo / VPN anomaly tag in raw status or action
        if "impossible" in act or "tor" in act or "anomalous" in st or "tor" in (ev.get("url_or_path") or "").lower():
            score += 0.35
            triggers.append("Anomalous VPN/Tor exit or impossible travel")

        results[ev["id"]] = (round(min(1.0, score), 3), triggers)
    return results


def _score_ml_behavioral_anomalies(events: list[dict[str, Any]]) -> dict[str, tuple[float, list[str]]]:
    """Unsupervised ML anomaly detector using NumPy robust Z-scores + PCA/SVD reconstruction error."""
    if not events:
        return {}

    user_ips: dict[str, set[str]] = defaultdict(set)
    user_counts: dict[str, int] = defaultdict(int)
    user_fails: dict[str, int] = defaultdict(int)
    for ev in events:
        emp = ev["employee"]
        user_counts[emp] += 1
        if ev.get("src_ip"):
            user_ips[emp].add(ev["src_ip"])
        if "fail" in ev["status"] or "deny" in ev["status"]:
            user_fails[emp] += 1

    feature_names = [
        "off_hours_deviation",
        "outbound_volume_log",
        "confidential_sales_flag",
        "external_destination_flag",
        "auth_failure_ratio",
        "ip_dispersion",
    ]

    matrix = np.zeros((len(events), len(feature_names)), dtype=np.float64)
    for idx, ev in enumerate(events):
        dt = _parse_iso(ev["timestamp"])
        # Distance from midday business peak (13:00 UTC)
        hour_dist = min(abs(dt.hour - 13), 24 - abs(dt.hour - 13)) / 12.0
        vol_log = math.log1p(max(0, int(ev.get("bytes_transferred") or 0))) / 20.0
        is_conf = 1.0 if ev.get("asset_classification") == "CONFIDENTIAL_SALES" else 0.0
        ext_dom = (ev.get("external_domain") or "").lower()
        is_ext = 1.0 if ext_dom and "company" not in ext_dom and "corp" not in ext_dom else 0.0
        emp = ev["employee"]
        fail_ratio = user_fails[emp] / max(1, user_counts[emp])
        ip_disp = min(1.0, len(user_ips[emp]) / 4.0)
        matrix[idx] = [hour_dist, vol_log, is_conf, is_ext, fail_ratio, ip_disp]

    # Standardize features robustly
    mean = np.mean(matrix, axis=0)
    std = np.std(matrix, axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    z_mat = (matrix - mean) / std

    # SVD subspace reconstruction error (autoencoder-equivalent linear manifold)
    if len(events) >= 4:
        _, _, vt = np.linalg.svd(z_mat, full_matrices=False)
        k = min(2, vt.shape[0])
        basis = vt[:k]
        reconstructed = (z_mat @ basis.T) @ basis
        recon_err = np.linalg.norm(z_mat - reconstructed, axis=1)
    else:
        recon_err = np.zeros(len(events), dtype=np.float64)

    mag_norm = np.linalg.norm(np.maximum(z_mat, 0.0), axis=1)
    raw_anomaly = 0.6 * mag_norm + 0.4 * recon_err

    # Smooth logistic squash into [0, 1]
    scores = 1.0 / (1.0 + np.exp(-(raw_anomaly - 2.1)))

    output: dict[str, tuple[float, list[str]]] = {}
    for idx, ev in enumerate(events):
        sc = round(float(scores[idx]), 3)
        reasons: list[str] = []
        if sc >= 0.45:
            # Identify top anomalous positive Z-score features
            row_z = z_mat[idx]
            top_indices = np.argsort(-row_z)[:3]
            for f_i in top_indices:
                if row_z[f_i] > 0.9:
                    reasons.append(f"ML outlier: {feature_names[f_i]} (+{row_z[f_i]:.1f}σ)")
            if not reasons:
                reasons.append(f"ML behavioral subspace deviation ({sc:.2f})")
        output[ev["id"]] = (sc, reasons)
    return output


def _classify_severity(score: float) -> str:
    if score >= 0.80:
        return "CRITICAL"
    if score >= 0.60:
        return "HIGH"
    if score >= 0.40:
        return "MEDIUM"
    if score >= 0.22:
        return "LOW"
    return "INFO"


def run_detection_sync(job_id: str | None = None, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Run full Part 2 detection + Part 3 correlation synchronously (called by async worker or tests)."""
    from .part3_correlation import build_correlated_cases

    now_iso = utc_now_iso()
    if job_id is None:
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        with db_session(db_path) as conn:
            conn.execute(
                """
                INSERT INTO detection_jobs (id, status, stage, created_at, updated_at)
                VALUES (?, 'RUNNING', 'LOADING_EVENTS', ?, ?)
                """,
                (job_id, now_iso, now_iso),
            )

    try:
        with db_session(db_path) as conn:
            rows = conn.execute("SELECT * FROM normalized_events ORDER BY timestamp ASC").fetchall()
            events = [dict(r) for r in rows]
            conn.execute(
                "UPDATE detection_jobs SET status='RUNNING', stage='RULE_ENGINE', total_events=?, updated_at=? WHERE id=?",
                (len(events), utc_now_iso(), job_id),
            )

        if not events:
            with db_session(db_path) as conn:
                conn.execute(
                    "UPDATE detection_jobs SET status='COMPLETED', stage='DONE', total_events=0, processed_events=0, updated_at=? WHERE id=?",
                    (utc_now_iso(), job_id),
                )
            return {"job_id": job_id, "status": "COMPLETED", "total_events": 0, "flagged_events": 0, "cases_built": 0}

        rule_results = _evaluate_rules(events)

        with db_session(db_path) as conn:
            conn.execute(
                "UPDATE detection_jobs SET stage='ML_ANOMALY_AND_NLP', updated_at=? WHERE id=?",
                (utc_now_iso(), job_id),
            )

        ml_results = _score_ml_behavioral_anomalies(events)

        updates = []
        flagged_count = 0
        for ev in events:
            eid = ev["id"]
            r_score, r_triggers = rule_results.get(eid, (0.0, []))
            m_score, m_reasons = ml_results.get(eid, (0.0, []))
            n_score, n_reasons = _score_nlp_text(ev)

            # Composite score: emphasize highest-confidence signal while boosting multi-signal agreement
            max_sig = max(r_score, m_score, n_score)
            weighted = 0.45 * r_score + 0.30 * m_score + 0.25 * n_score
            composite = round(min(1.0, 0.55 * max_sig + 0.45 * weighted + (0.08 if (r_score >= 0.4 and (m_score >= 0.45 or n_score >= 0.45)) else 0.0)), 3)
            severity = _classify_severity(composite)
            is_flagged = 1 if (composite >= 0.40 or r_score >= 0.45 or n_score >= 0.55) else 0
            if is_flagged:
                flagged_count += 1

            updates.append(
                (
                    r_score,
                    m_score,
                    n_score,
                    composite,
                    severity,
                    is_flagged,
                    json.dumps(r_triggers),
                    json.dumps(m_reasons),
                    json.dumps(n_reasons),
                    eid,
                )
            )

        with db_session(db_path) as conn:
            conn.executemany(
                """
                UPDATE normalized_events
                SET rule_score=?, ml_score=?, nlp_score=?, composite_score=?,
                    severity=?, is_flagged=?, rule_triggers_json=?,
                    ml_reasons_json=?, nlp_reasons_json=?
                WHERE id=?
                """,
                updates,
            )
            conn.execute(
                "UPDATE detection_jobs SET stage='CORRELATION_TIMELINE', processed_events=?, flagged_events=?, updated_at=? WHERE id=?",
                (len(events), flagged_count, utc_now_iso(), job_id),
            )

        cases = build_correlated_cases(db_path=db_path)

        with db_session(db_path) as conn:
            conn.execute(
                "UPDATE detection_jobs SET status='COMPLETED', stage='DONE', cases_built=?, updated_at=? WHERE id=?",
                (len(cases), utc_now_iso(), job_id),
            )

        return {
            "job_id": job_id,
            "status": "COMPLETED",
            "total_events": len(events),
            "flagged_events": flagged_count,
            "cases_built": len(cases),
        }
    except Exception as exc:
        with db_session(db_path) as conn:
            conn.execute(
                "UPDATE detection_jobs SET status='FAILED', stage='ERROR', error_message=?, updated_at=? WHERE id=?",
                (str(exc), utc_now_iso(), job_id),
            )
        raise


def enqueue_detection_job(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Queue an asynchronous detection & correlation job in the background worker pool."""
    job_id = f"job-{uuid.uuid4().hex[:10]}"
    now_iso = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO detection_jobs (id, status, stage, created_at, updated_at)
            VALUES (?, 'QUEUED', 'QUEUED', ?, ?)
            """,
            (job_id, now_iso, now_iso),
        )
    _WORKER_POOL.submit(run_detection_sync, job_id, db_path)
    return {"job_id": job_id, "status": "QUEUED", "stage": "QUEUED", "created_at": now_iso}


def get_job_status(job_id: str, db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Return status of an async detection job."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM detection_jobs WHERE id = ?", (job_id,)).fetchone()
    return row_to_dict(row)


def get_latest_job(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Return the most recent detection job."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM detection_jobs ORDER BY created_at DESC LIMIT 1").fetchone()
    return row_to_dict(row)
