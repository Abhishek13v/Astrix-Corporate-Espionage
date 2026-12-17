"""HTTP API & Static Web Server integrating Parts 1–4."""

from __future__ import annotations

import base64
import json
import mimetypes
from email.parser import BytesParser
from email.policy import default as email_policy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .db import DEFAULT_DB_PATH, init_db, reset_db
from .part1_ingestion import ingest_file, list_evidence, verify_all_evidence
from .part2_detection import enqueue_detection_job, get_job_status, run_detection_sync
from .part3_correlation import get_case_detail, list_cases
from .part4_reporting import (
    export_case_json,
    export_case_markdown,
    export_case_pdf,
    get_dashboard_overview,
    query_events,
)
from .sample_data import (
    SAMPLE_AUTH_VPN_CSV,
    SAMPLE_EMAILS_JSON,
    SAMPLE_FILE_ACTIVITY_JSONL,
    SAMPLE_NETWORK_PROXY_CSV,
    load_sample_dataset,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Parse multipart/form-data using Python 3.13 stdlib email.parser."""
    header_bytes = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    msg = BytesParser(policy=email_policy).parsebytes(header_bytes + body)

    fields: dict[str, str] = {}
    files: list[dict[str, Any]] = []
    if not msg.is_multipart():
        return fields, files

    for part in msg.iter_parts():
        disp = part.get("Content-Disposition", "")
        if not disp:
            continue
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename:
            files.append({"field": name or "files", "filename": filename, "content": payload})
        elif name:
            fields[name] = payload.decode("utf-8", errors="replace")
    return fields, files


class ThreatPlatformHandler(BaseHTTPRequestHandler):
    """REST API + static frontend request handler."""

    db_path: Path | str = DEFAULT_DB_PATH

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy default stderr access logs during tests unless needed
        pass

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _serve_static(self, rel_path: str) -> None:
        target = (STATIC_DIR / rel_path.lstrip("/")).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
            return
        ctype, _ = mimetypes.guess_type(str(target))
        self._send_bytes(HTTPStatus.OK, target.read_bytes(), ctype or "application/octet-stream")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/api/dashboard":
            self._send_json(HTTPStatus.OK, get_dashboard_overview(db_path=self.db_path))
            return

        if path == "/api/evidence":
            self._send_json(HTTPStatus.OK, list_evidence(db_path=self.db_path))
            return

        if path == "/api/events":
            result = query_events(
                source_type=qs.get("source_type", [None])[0],
                severity=qs.get("severity", [None])[0],
                employee=qs.get("employee", [None])[0],
                case_id=qs.get("case_id", [None])[0],
                flagged_only=qs.get("flagged_only", ["false"])[0].lower() == "true",
                search=qs.get("search", [None])[0],
                limit=int(qs.get("limit", ["120"])[0]),
                offset=int(qs.get("offset", ["0"])[0]),
                db_path=self.db_path,
            )
            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/api/cases":
            self._send_json(HTTPStatus.OK, {"cases": list_cases(db_path=self.db_path)})
            return

        if path.startswith("/api/jobs/"):
            job_id = path.split("/api/jobs/", 1)[1].strip("/")
            job = get_job_status(job_id, db_path=self.db_path)
            if not job:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Job not found"})
                return
            self._send_json(HTTPStatus.OK, job)
            return

        if path.startswith("/api/cases/") and path.endswith("/export"):
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid export path"})
                return
            case_id = parts[2]
            fmt = qs.get("format", ["json"])[0].lower()
            if fmt == "json":
                txt = export_case_json(case_id, db_path=self.db_path)
                if txt is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found"})
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    txt.encode("utf-8"),
                    "application/json; charset=utf-8",
                    {"Content-Disposition": f'attachment; filename="{case_id}_report.json"'},
                )
                return
            if fmt in ("md", "markdown"):
                txt = export_case_markdown(case_id, db_path=self.db_path)
                if txt is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found"})
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    txt.encode("utf-8"),
                    "text/markdown; charset=utf-8",
                    {"Content-Disposition": f'attachment; filename="{case_id}_report.md"'},
                )
                return
            if fmt == "pdf":
                pdf_bytes = export_case_pdf(case_id, db_path=self.db_path)
                if pdf_bytes is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found"})
                    return
                self._send_bytes(
                    HTTPStatus.OK,
                    pdf_bytes,
                    "application/pdf",
                    {"Content-Disposition": f'attachment; filename="{case_id}_report.pdf"'},
                )
                return
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Unsupported format '{fmt}'"})
            return

        if path.startswith("/api/cases/"):
            case_id = path.split("/api/cases/", 1)[1].strip("/")
            detail = get_case_detail(case_id, db_path=self.db_path)
            if not detail:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Case not found"})
                return
            self._send_json(HTTPStatus.OK, detail)
            return

        if path.startswith("/api/sample-templates/"):
            stype = path.split("/api/sample-templates/", 1)[1].strip("/")
            templates = {
                "auth_vpn": ("auth_vpn_template.csv", "text/csv; charset=utf-8", SAMPLE_AUTH_VPN_CSV.encode("utf-8")),
                "file_activity": ("file_activity_template.jsonl", "application/x-ndjson; charset=utf-8", SAMPLE_FILE_ACTIVITY_JSONL.encode("utf-8")),
                "email": ("emails_template.json", "application/json; charset=utf-8", SAMPLE_EMAILS_JSON.encode("utf-8")),
                "network_proxy": ("network_proxy_template.csv", "text/csv; charset=utf-8", SAMPLE_NETWORK_PROXY_CSV.encode("utf-8")),
            }
            if stype not in templates:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown template type"})
                return
            fname, ctype, content = templates[stype]
            self._send_bytes(
                HTTPStatus.OK,
                content,
                ctype,
                {"Content-Disposition": f'attachment; filename="{fname}"'},
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/ingest":
            ctype = self.headers.get("Content-Type", "")
            raw_body = self._read_body()
            ingested: list[dict[str, Any]] = []
            run_sync = False

            try:
                if "multipart/form-data" in ctype:
                    fields, files = _parse_multipart(ctype, raw_body)
                    default_source = fields.get("source_type") or None
                    actor = fields.get("actor", "investigator")
                    run_sync = fields.get("sync", "false").lower() == "true"
                    if not files:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No files uploaded"})
                        return
                    for f in files:
                        src = fields.get(f"source_type_{f['filename']}", default_source)
                        ingested.append(
                            ingest_file(
                                filename=f["filename"],
                                raw_bytes=f["content"],
                                source_type=src,
                                actor=actor,
                                db_path=self.db_path,
                            )
                        )
                else:
                    payload = json.loads(raw_body.decode("utf-8") or "{}")
                    files_list = payload.get("files", [])
                    actor = payload.get("actor", "investigator")
                    run_sync = bool(payload.get("sync", False))
                    if not files_list:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No files provided in JSON payload"})
                        return
                    for item in files_list:
                        if "content_base64" in item:
                            content_bytes = base64.b64decode(item["content_base64"])
                        else:
                            content_bytes = str(item.get("content", "")).encode("utf-8")
                        ingested.append(
                            ingest_file(
                                filename=item["filename"],
                                raw_bytes=content_bytes,
                                source_type=item.get("source_type"),
                                actor=actor,
                                db_path=self.db_path,
                            )
                        )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Ingestion failed: {exc}"})
                return

            job = run_detection_sync(db_path=self.db_path) if run_sync else enqueue_detection_job(db_path=self.db_path)
            self._send_json(HTTPStatus.CREATED, {"ingested": ingested, "job": job})
            return

        if path == "/api/ingest/sample":
            raw_body = self._read_body()
            payload = json.loads(raw_body.decode("utf-8") or "{}") if raw_body else {}
            async_mode = not bool(payload.get("sync", False))
            res = load_sample_dataset(async_mode=async_mode, db_path=self.db_path)
            self._send_json(HTTPStatus.CREATED, res)
            return

        if path == "/api/evidence/verify":
            res = verify_all_evidence(db_path=self.db_path)
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/detect/run":
            job = enqueue_detection_job(db_path=self.db_path)
            self._send_json(HTTPStatus.ACCEPTED, job)
            return

        if path == "/api/reset":
            reset_db(db_path=self.db_path)
            self._send_json(HTTPStatus.OK, {"status": "reset_complete"})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})


def create_server(host: str = "127.0.0.1", port: int = 8080, db_path: Path | str = DEFAULT_DB_PATH) -> ThreadingHTTPServer:
    """Initialize DB and create a configured ThreadingHTTPServer."""
    init_db(db_path)

    class BoundHandler(ThreatPlatformHandler):
        pass

    BoundHandler.db_path = db_path
    return ThreadingHTTPServer((host, port), BoundHandler)


def run_server(host: str = "127.0.0.1", port: int = 8080, db_path: Path | str = DEFAULT_DB_PATH) -> None:
    """Start the HTTP server and block until interrupted."""
    server = create_server(host=host, port=port, db_path=db_path)
    actual_port = server.server_address[1]
    print(f"Sentinel Leak Investigator running at http://{host}:{actual_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
