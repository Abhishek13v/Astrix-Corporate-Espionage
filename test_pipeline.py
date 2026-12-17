"""End-to-end tests covering Parts 1-4 and the HTTP server API."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db import db_session, init_db
from app.part1_ingestion import compute_sha256, ingest_file, verify_all_evidence
from app.part2_detection import enqueue_detection_job, get_job_status, run_detection_sync
from app.part3_correlation import get_case_detail, list_cases
from app.part4_reporting import (
    export_case_json,
    export_case_markdown,
    export_case_pdf,
    get_dashboard_overview,
    query_events,
)
from app.sample_data import load_sample_dataset
from app.server import create_server


class ThreatPlatformTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_inv.db"
        init_db(self.db_path)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_part1_ingestion_sha256_and_tamper_detection(self) -> None:
        syslog_bytes = (
            b'2026-12-16T23:45:00Z employee=j.doe src_ip=203.0.113.5 '
            b'device_id=LAP-99 action=file_download asset_name="Q4_Sales_Deck.pdf" '
            b'bytes_transferred=22000000 status=success\n'
        )
        res = ingest_file(
            filename="syslog_file_activity.log",
            raw_bytes=syslog_bytes,
            source_type="file_activity",
            db_path=self.db_path,
        )
        self.assertEqual(res["sha256"], compute_sha256(syslog_bytes))
        self.assertEqual(res["record_count"], 1)

        ok_verify = verify_all_evidence(db_path=self.db_path)
        self.assertTrue(ok_verify["all_files_valid"])
        self.assertTrue(ok_verify["audit_chain_valid"])

        # Simulate evidence tampering in DB raw_content
        with db_session(self.db_path) as conn:
            conn.execute("UPDATE evidence_files SET raw_content = ? WHERE id = ?", (b"tampered", res["evidence_id"]))

        bad_verify = verify_all_evidence(db_path=self.db_path)
        self.assertFalse(bad_verify["all_files_valid"])
        self.assertEqual(bad_verify["files"][0]["status"], "TAMPERED")

    def test_parts_2_3_4_full_pipeline_and_exports(self) -> None:
        load_sample_dataset(async_mode=False, db_path=self.db_path)

        overview = get_dashboard_overview(db_path=self.db_path)
        kpis = overview["kpis"]
        self.assertGreaterEqual(kpis["evidence_files"], 4)
        self.assertGreaterEqual(kpis["active_alerts"], 8)
        self.assertGreaterEqual(kpis["high_risk_users"], 2)
        self.assertGreaterEqual(kpis["flagged_emails"], 2)
        self.assertGreaterEqual(kpis["leaked_files"], 3)

        cases = list_cases(db_path=self.db_path)
        self.assertGreaterEqual(len(cases), 2)

        vance_case = next((c for c in cases if c["primary_employee"] == "m.vance"), None)
        self.assertIsNotNone(vance_case)
        assert vance_case is not None
        self.assertEqual(vance_case["severity"], "CRITICAL")
        self.assertEqual(len(vance_case["focus_areas"]), 4)

        detail = get_case_detail(vance_case["id"], db_path=self.db_path)
        self.assertIsNotNone(detail)
        assert detail is not None
        self.assertGreaterEqual(len(detail["attack_chain"]), 6)

        # Explorer query check
        explorer = query_events(employee="m.vance", flagged_only=True, db_path=self.db_path)
        self.assertGreaterEqual(explorer["total"], 6)

        # Exports (JSON, Markdown, PDF)
        json_rep = export_case_json(vance_case["id"], db_path=self.db_path)
        self.assertIsNotNone(json_rep)
        parsed_rep = json.loads(json_rep or "{}")
        self.assertEqual(parsed_rep["case"]["id"], vance_case["id"])
        self.assertEqual(len(parsed_rep["evidence_chain_of_custody"]), 4)

        md_rep = export_case_markdown(vance_case["id"], db_path=self.db_path)
        self.assertIn("## Chronological Attack / Leak Chain", md_rep or "")
        self.assertIn("Q4_Enterprise_Sales_Pipeline.xlsx", md_rep or "")

        pdf_bytes = export_case_pdf(vance_case["id"], db_path=self.db_path)
        self.assertIsNotNone(pdf_bytes)
        assert pdf_bytes is not None
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf_bytes)
        self.assertIn(b"INCIDENT CASE REPORT", pdf_bytes)

    def test_async_worker_and_live_http_server(self) -> None:
        server = create_server(host="127.0.0.1", port=0, db_path=self.db_path)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"

            # 1. Serve index.html
            with urllib.request.urlopen(f"{base}/") as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("Sentinel Leak Investigator", html)

            # 2. Load sample via async endpoint
            req = urllib.request.Request(
                f"{base}/api/ingest/sample",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 201)
                data = json.loads(resp.read().decode("utf-8"))
                job_id = data["job"]["job_id"]

            # Poll async worker completion
            deadline = time.time() + 10.0
            job_status = None
            while time.time() < deadline:
                with urllib.request.urlopen(f"{base}/api/jobs/{job_id}") as jresp:
                    job_data = json.loads(jresp.read().decode("utf-8"))
                    job_status = job_data["status"]
                    if job_status in ("COMPLETED", "FAILED"):
                        break
                time.sleep(0.1)
            self.assertEqual(job_status, "COMPLETED")

            # 3. Verify dashboard & PDF download over HTTP
            with urllib.request.urlopen(f"{base}/api/dashboard") as dresp:
                dash = json.loads(dresp.read().decode("utf-8"))
                self.assertGreaterEqual(dash["kpis"]["correlated_cases"], 2)
                first_case_id = dash["cases"][0]["id"]

            with urllib.request.urlopen(f"{base}/api/cases/{first_case_id}/export?format=pdf") as presp:
                self.assertEqual(presp.status, 200)
                self.assertEqual(presp.headers.get("Content-Type"), "application/pdf")
                pdf_body = presp.read()
                self.assertTrue(pdf_body.startswith(b"%PDF-1.4"))

            # 4. Verify static CSS/JS & multipart file upload
            with urllib.request.urlopen(f"{base}/static/styles.css") as cresp:
                self.assertEqual(cresp.status, 200)
            with urllib.request.urlopen(f"{base}/static/app.js") as jresp:
                self.assertEqual(jresp.status, 200)

            boundary = "----SentinelBoundary123"
            csv_payload = (
                "timestamp,employee,src_ip,device_id,action,status,asset_name,bytes_transferred\n"
                "2026-12-16T23:55:00Z,k.lee,198.51.100.9,LAP-LEE-02,bulk_download,success,Q4_Sales_Targets.csv,19000000\n"
            )
            mp_body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="source_type"\r\n\r\nfile_activity\r\n'
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="sync"\r\n\r\ntrue\r\n'
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="files"; filename="custom_dlp.csv"\r\n'
                f"Content-Type: text/csv\r\n\r\n{csv_payload}\r\n"
                f"--{boundary}--\r\n"
            ).encode("utf-8")
            mp_req = urllib.request.Request(
                f"{base}/api/ingest",
                data=mp_body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                method="POST",
            )
            with urllib.request.urlopen(mp_req) as mpresp:
                self.assertEqual(mpresp.status, 201)
                mp_res = json.loads(mpresp.read().decode("utf-8"))
                self.assertEqual(mp_res["ingested"][0]["filename"], "custom_dlp.csv")
                self.assertEqual(mp_res["job"]["status"], "COMPLETED")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
