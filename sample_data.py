"""Realistic multi-source sample investigation logs across all 4 focus areas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH
from .part1_ingestion import ingest_file
from .part2_detection import enqueue_detection_job, run_detection_sync

SAMPLE_AUTH_VPN_CSV = """timestamp,employee,src_ip,device_id,action,status,auth_method,vpn_gateway
2026-12-16T09:05:11Z,a.patel,10.20.4.18,LAP-PATEL-01,vpn_login,success,mfa_push,us-east-gw
2026-12-16T09:12:40Z,j.kowalski,10.20.4.22,LAP-KOWAL-04,sso_login,success,mfa_totp,corp-sso
2026-12-16T10:15:02Z,r.silva,10.20.4.31,LAP-SILVA-02,vpn_login,success,mfa_push,us-west-gw
2026-12-16T11:30:19Z,s.kim,10.20.4.45,LAP-KIM-09,sso_login,success,mfa_push,corp-sso
2026-12-16T22:41:05Z,m.vance,185.220.101.44,LAP-VANCE-07,vpn_login,failed,password,eu-edge-gw
2026-12-16T22:42:18Z,m.vance,185.220.101.44,LAP-VANCE-07,vpn_login,failed,password,eu-edge-gw
2026-12-16T22:43:09Z,m.vance,185.220.101.44,LAP-VANCE-07,vpn_login,failed,password,eu-edge-gw
2026-12-16T22:44:51Z,m.vance,185.220.101.44,LAP-VANCE-07,vpn_login_tor_exit,success,mfa_bypass_token,eu-edge-gw
2026-12-16T23:18:10Z,e.chen,91.199.212.77,LAP-CHEN-03,vpn_login,failed,password,apac-gw
2026-12-16T23:19:44Z,e.chen,91.199.212.77,LAP-CHEN-03,vpn_login,success,password_only,apac-gw
"""

SAMPLE_FILE_ACTIVITY_JSONL = "\n".join(
    [
        json.dumps({"timestamp": "2026-12-16T09:30:00Z", "employee": "a.patel", "device_id": "LAP-PATEL-01", "src_ip": "10.20.4.18", "asset_name": "Weekly_Standup_Notes.docx", "file_path": "/team/ops/Weekly_Standup_Notes.docx", "action": "file_read", "status": "success", "bytes_transferred": 48200, "classification": "INTERNAL"}),
        json.dumps({"timestamp": "2026-12-16T10:40:12Z", "employee": "j.kowalski", "device_id": "LAP-KOWAL-04", "src_ip": "10.20.4.22", "asset_name": "Onboarding_Guide_2026.pdf", "file_path": "/hr/docs/Onboarding_Guide_2026.pdf", "action": "file_read", "status": "success", "bytes_transferred": 312000, "classification": "INTERNAL"}),
        json.dumps({"timestamp": "2026-12-16T13:15:22Z", "employee": "r.silva", "device_id": "LAP-SILVA-02", "src_ip": "10.20.4.31", "asset_name": "Product_Roadmap_Draft.pptx", "file_path": "/product/Product_Roadmap_Draft.pptx", "action": "file_edit", "status": "success", "bytes_transferred": 1240000, "classification": "INTERNAL"}),
        json.dumps({"timestamp": "2026-12-16T22:52:14Z", "employee": "m.vance", "device_id": "LAP-VANCE-07", "src_ip": "185.220.101.44", "asset_name": "Q4_Enterprise_Sales_Pipeline.xlsx", "file_path": "/sharepoint/sales/confidential/Q4_Enterprise_Sales_Pipeline.xlsx", "action": "bulk_download", "status": "success", "bytes_transferred": 18400000, "classification": "CONFIDENTIAL_SALES"}),
        json.dumps({"timestamp": "2026-12-16T22:54:03Z", "employee": "m.vance", "device_id": "LAP-VANCE-07", "src_ip": "185.220.101.44", "asset_name": "Strategic_Pricing_2027.pdf", "file_path": "/sharepoint/sales/confidential/Strategic_Pricing_2027.pdf", "action": "bulk_download", "status": "success", "bytes_transferred": 9200000, "classification": "CONFIDENTIAL_SALES"}),
        json.dumps({"timestamp": "2026-12-16T22:56:40Z", "employee": "m.vance", "device_id": "LAP-VANCE-07", "src_ip": "185.220.101.44", "asset_name": "Top_500_CRM_Accounts.csv", "file_path": "/crm/exports/Top_500_CRM_Accounts.csv", "action": "archive_zip_export", "status": "success", "bytes_transferred": 24800000, "classification": "CONFIDENTIAL_SALES"}),
        json.dumps({"timestamp": "2026-12-16T23:24:05Z", "employee": "e.chen", "device_id": "LAP-CHEN-03", "src_ip": "91.199.212.77", "asset_name": "EMEA_Renewals_Forecast.xlsx", "file_path": "/sales/emea/EMEA_Renewals_Forecast.xlsx", "action": "file_download", "status": "success", "bytes_transferred": 4100000, "classification": "CONFIDENTIAL_SALES"}),
    ]
)

SAMPLE_EMAILS_JSON = json.dumps(
    [
        {
            "timestamp": "2026-12-16T11:02:10Z",
            "employee": "a.patel",
            "device_id": "LAP-PATEL-01",
            "src_ip": "10.20.4.18",
            "action": "email_send",
            "status": "delivered",
            "recipients": "team-ops@company.internal",
            "subject": "Sprint planning agenda for Thursday",
            "body": "Hi team, please review the sprint notes before 2pm.",
            "bytes_transferred": 24000,
        },
        {
            "timestamp": "2026-12-16T14:20:00Z",
            "employee": "s.kim",
            "device_id": "LAP-KIM-09",
            "src_ip": "10.20.4.45",
            "action": "email_send",
            "status": "delivered",
            "recipients": "legal-review@company.internal",
            "subject": "Updated vendor template",
            "body": "Attached is the standard template for Q1 vendor onboarding.",
            "bytes_transferred": 145000,
        },
        {
            "timestamp": "2026-12-16T23:04:19Z",
            "employee": "m.vance",
            "device_id": "LAP-VANCE-07",
            "src_ip": "185.220.101.44",
            "action": "external_forward",
            "status": "delivered",
            "recipients": "m.vance.private@proton.me; talent@competitor-intel.io",
            "subject": "Confidential Q4 Enterprise Sales Pipeline & Pricing Backup",
            "body": "Off the record: attached the full Q4 enterprise customer list, ARR forecast, and 2027 pricing archive. Delete after reading and verify on personal drive.",
            "asset_name": "Q4_Enterprise_Sales_Pipeline.xlsx",
            "bytes_transferred": 18450000,
        },
        {
            "timestamp": "2026-12-16T23:12:30Z",
            "employee": "e.chen",
            "device_id": "LAP-CHEN-03",
            "src_ip": "91.199.212.77",
            "action": "email_received",
            "status": "delivered",
            "recipients": "e.chen@company.internal",
            "external_domain": "secure-sso-verify.com",
            "subject": "URGENT: Your Corporate Password Reset Expires Immediately",
            "body": "Action required: your MFA token is suspended. Verify your corporate credentials now at https://secure-sso-verify.com/login-reset to avoid lockout.",
            "url_or_path": "https://secure-sso-verify.com/login-reset",
            "bytes_transferred": 18200,
        },
    ],
    indent=2,
)

SAMPLE_NETWORK_PROXY_CSV = """timestamp,employee,src_ip,dest_ip,device_id,action,status,domain,url,bytes_out,asset_name
2026-12-16T09:45:00Z,a.patel,10.20.4.18,140.82.114.4,LAP-PATEL-01,https_get,allowed,github.com,https://github.com/org/internal-tools,84000,
2026-12-16T12:10:00Z,j.kowalski,10.20.4.22,151.101.1.69,LAP-KOWAL-04,https_get,allowed,docs.python.org,https://docs.python.org/3/,51000,
2026-12-16T23:09:45Z,m.vance,185.220.101.44,66.203.125.15,LAP-VANCE-07,https_upload_post,allowed,mega.nz,https://mega.nz/upload/q4_sales_bundle.zip,52400000,Top_500_CRM_Accounts.csv
2026-12-16T23:11:12Z,m.vance,185.220.101.44,104.21.48.92,LAP-VANCE-07,https_upload_put,allowed,competitor-intel.io,https://competitor-intel.io/drop/pricing_2027,14200000,Strategic_Pricing_2027.pdf
2026-12-16T23:28:19Z,e.chen,91.199.212.77,172.67.188.10,LAP-CHEN-03,https_post,allowed,wetransfer.com,https://wetransfer.com/send/emea_renewals,4300000,EMEA_Renewals_Forecast.xlsx
"""


SAMPLE_FILES: list[tuple[str, str, bytes]] = [
    ("auth_vpn_logs.csv", "auth_vpn", SAMPLE_AUTH_VPN_CSV.encode("utf-8")),
    ("file_internal_activity.jsonl", "file_activity", SAMPLE_FILE_ACTIVITY_JSONL.encode("utf-8")),
    ("corporate_emails.json", "email", SAMPLE_EMAILS_JSON.encode("utf-8")),
    ("network_proxy_flows.csv", "network_proxy", SAMPLE_NETWORK_PROXY_CSV.encode("utf-8")),
]


def load_sample_dataset(
    async_mode: bool = True,
    db_path: Path | str = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Ingest all 4 sample log sources and trigger detection + correlation."""
    ingested = []
    for fname, stype, content in SAMPLE_FILES:
        ingested.append(
            ingest_file(
                filename=fname,
                raw_bytes=content,
                source_type=stype,
                actor="demo_investigator",
                db_path=db_path,
            )
        )

    if async_mode:
        job = enqueue_detection_job(db_path=db_path)
    else:
        job = run_detection_sync(db_path=db_path)

    return {"ingested": ingested, "job": job}
