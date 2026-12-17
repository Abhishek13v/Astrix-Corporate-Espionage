import type { CaseSummaryOption, SourceType } from '../../types/forensics.ts';

export interface SampleArtifactSpec {
  filename: string;
  sourceHint: SourceType;
  content: string;
}

export interface SampleCaseDefinition extends CaseSummaryOption {
  artifacts: SampleArtifactSpec[];
}

export const SAMPLE_BRANCH_WARS_ARTIFACTS: SampleArtifactSpec[] = [
  {
    filename: 'auth_vpn_logs.csv',
    sourceHint: 'auth',
    content: [
      'event_id,timestamp,actor_user,actor_ip,source_type,target_resource,action,status,location,device_id,summary',
      'AUTH-001,2026-12-16T09:04:12Z,j.halpert,10.24.4.18,auth,VPN-Stamford-GW,VPN_LOGIN,SUCCESS,Stamford CT,DM-LT-204,Standard morning VPN login',
      'AUTH-002,2026-12-16T09:11:45Z,p.beesly,10.24.2.11,auth,AD-Scranton-DC1,SSO_LOGIN,SUCCESS,Scranton PA,DM-WS-102,Front desk workstation sign-in',
      'AUTH-003,2026-12-16T09:15:02Z,o.martinez,10.24.3.22,auth,ERP-Finance-Portal,SSO_LOGIN,SUCCESS,Scranton PA,DM-WS-118,Accounting portal session start',
      'AUTH-004,2026-12-16T09:22:30Z,s.hudson,10.24.4.41,auth,CRM-Sales-Hub,SSO_LOGIN,SUCCESS,Scranton PA,DM-LT-139,Routine CRM sign-in',
      'AUTH-005,2026-12-16T14:18:09Z,d.schrute,10.24.4.12,auth,AD-Scranton-DC1,SSO_LOGIN,SUCCESS,Scranton PA,DM-WS-107,Midday workstation authentication',
      'AUTH-006,2026-12-16T23:14:05Z,r.howard,185.220.101.44,auth,VPN-NY-Exec,VPN_LOGIN,FAILED,Frankfurt Exit Node,UNKNOWN-MAC,Failed VPN attempt from external exit node',
      'AUTH-007,2026-12-16T23:14:29Z,r.howard,185.220.101.44,auth,VPN-NY-Exec,VPN_LOGIN,FAILED,Frankfurt Exit Node,UNKNOWN-MAC,Failed VPN attempt from external exit node',
      'AUTH-008,2026-12-16T23:14:51Z,r.howard,185.220.101.44,auth,VPN-NY-Exec,VPN_LOGIN,FAILED,Frankfurt Exit Node,UNKNOWN-MAC,Failed VPN attempt from external exit node',
      'AUTH-009,2026-12-16T23:16:10Z,r.howard,185.220.101.44,auth,VPN-NY-Exec,VPN_LOGIN,SUCCESS,External Proxy Relay,DM-MBP-009,Off-hours remote VPN authenticated after failed attempts',
      'AUTH-010,2026-12-16T23:19:44Z,r.howard,185.220.101.44,auth,Executive_Vault_Share,PRIVILEGE_ESCALATE,SUCCESS,Remote Session,DM-MBP-009,Elevated share access on Executive_Vault_Share',
      'AUTH-011,2026-12-17T01:42:18Z,d.schrute,10.24.4.12,auth,Scranton_Branch_Archive,VPN_LOGIN,SUCCESS,Scranton PA,DM-WS-107,Late-night local branch login for manual backup',
    ].join('\n'),
  },
  {
    filename: 'file_internal_activity.csv',
    sourceHint: 'file_activity',
    content: [
      'event_id,timestamp,actor_user,actor_ip,source_type,target_resource,action,bytes,device_id,summary',
      'FILE-101,2026-12-16T10:05:11Z,j.halpert,10.24.4.18,file_activity,Stamford_Weekly_Orders.xlsx,READ_FILE,420000,DM-LT-204,Opened weekly Stamford branch order sheet',
      'FILE-102,2026-12-16T10:34:20Z,o.martinez,10.24.3.22,file_activity,Q4_Payroll_Reconciliation.xlsx,READ_FILE,1150000,DM-WS-118,Routine accounting reconciliation',
      'FILE-103,2026-12-16T11:12:04Z,s.hudson,10.24.4.41,file_activity,Client_Call_List_NE.csv,READ_FILE,185000,DM-LT-139,Viewed regional call sheet',
      'FILE-104,2026-12-16T15:40:00Z,p.beesly,10.24.2.11,file_activity,Office_Supply_Inventory.xlsx,UPDATE_FILE,98000,DM-WS-102,Updated Scranton toner supply log',
      'FILE-105,2026-12-16T23:24:15Z,r.howard,185.220.101.44,file_activity,Q4_Client_Pricing_Matrix.xlsx,BULK_EXPORT,18400000,DM-MBP-009,Exported full enterprise client pricing matrix',
      'FILE-106,2026-12-16T23:28:09Z,r.howard,185.220.101.44,file_activity,Dunder_Key_Accounts_2026.csv,BULK_EXPORT,24600000,DM-MBP-009,Exported top 500 regional paper buyer contracts and margins',
      'FILE-107,2026-12-16T23:32:47Z,r.howard,185.220.101.44,file_activity,scranton_sales_bundle.zip,ARCHIVE_STAGING,39800000,DM-MBP-009,Compressed exported pricing and key accounts into staging archive',
      'FILE-108,2026-12-16T23:49:02Z,r.howard,185.220.101.44,file_activity,/var/log/dm-audit.log,CLEAR_LOG,0,DM-MBP-009,Attempted truncation of local file access audit log',
      'FILE-109,2026-12-17T01:48:33Z,d.schrute,10.24.4.12,file_activity,Scranton_Sales_Backup.tar.gz,USB_COPY,8400000,DM-WS-107,Copied branch sales ledger archive to encrypted BeetDrive USB',
    ].join('\n'),
  },
  {
    filename: 'network_proxy_flows.jsonl',
    sourceHint: 'network',
    content: [
      {
        event_id: 'NET-201',
        timestamp: '2026-12-16T10:15:00Z',
        actor_user: 'j.halpert',
        actor_ip: '10.24.4.18',
        source_type: 'network',
        target_resource: 'crm.dundermifflin.local',
        action: 'HTTPS_GET',
        bytes: 640000,
        device_id: 'DM-LT-204',
        summary: 'Standard CRM sync over corporate TLS proxy',
      },
      {
        event_id: 'NET-202',
        timestamp: '2026-12-16T13:20:44Z',
        actor_user: 'o.martinez',
        actor_ip: '10.24.3.22',
        source_type: 'network',
        target_resource: 'irs-efiling.gov',
        action: 'HTTPS_POST',
        bytes: 410000,
        device_id: 'DM-WS-118',
        summary: 'Quarterly tax filing submission',
      },
      {
        event_id: 'NET-203',
        timestamp: '2026-12-16T23:39:12Z',
        actor_user: 'r.howard',
        actor_ip: '185.220.101.44',
        source_type: 'network',
        target_resource: 'mega.nz/drop/branch-wars-q4',
        action: 'EXTERNAL_UPLOAD',
        bytes: 39800000,
        device_id: 'DM-MBP-009',
        summary: 'Outbound TLS upload of scranton_sales_bundle.zip (Q4_Client_Pricing_Matrix) to external cloud drop',
      },
      {
        event_id: 'NET-204',
        timestamp: '2026-12-16T23:44:05Z',
        actor_user: 'r.howard',
        actor_ip: '185.220.101.44',
        source_type: 'network',
        target_resource: 'api.competitor-intel.io',
        action: 'HTTPS_POST',
        bytes: 6200000,
        device_id: 'DM-MBP-009',
        summary: 'Post-upload payload transfer of client_roster metadata to external endpoint',
      },
    ]
      .map((row) => JSON.stringify(row))
      .join('\n'),
  },
  {
    filename: 'corporate_emails.json',
    sourceHint: 'email',
    content: JSON.stringify(
      [
        {
          event_id: 'MAIL-301',
          timestamp: '2026-12-16T09:42:00Z',
          actor_user: 'j.halpert',
          actor_ip: '10.24.4.18',
          source_type: 'email',
          sender: 'j.halpert@dundermifflin.local',
          recipient: 'p.beesly@dundermifflin.local',
          target_resource: 'p.beesly@dundermifflin.local',
          action: 'EMAIL_SENT',
          subject: 'Stamford Q4 Client Call Schedule',
          summary: 'Hey Pam, sharing the updated morning call schedule for Thursday.',
        },
        {
          event_id: 'MAIL-302',
          timestamp: '2026-12-16T14:05:19Z',
          actor_user: 'p.beesly',
          actor_ip: '10.24.2.11',
          source_type: 'email',
          sender: 'hr-support@dunder-miff1in.com',
          recipient: 'p.beesly@dundermifflin.local',
          target_resource: 'p.beesly@dundermifflin.local',
          action: 'EMAIL_RECEIVED',
          subject: 'URGENT: Verify payroll credentials immediately',
          summary: 'Your payroll password expires in 2 hours. Verify credentials immediately at the external link.',
        },
        {
          event_id: 'MAIL-303',
          timestamp: '2026-12-16T23:46:30Z',
          actor_user: 'r.howard',
          actor_ip: '185.220.101.44',
          source_type: 'email',
          sender: 'r.howard@dundermifflin.local',
          recipient: 'staples-intel-drop@proton.me',
          target_resource: 'staples-intel-drop@proton.me',
          action: 'EMAIL_SENT',
          subject: 'Re: Stamford & Scranton Pricing Matrix — Off the record',
          attachment: 'scranton_sales_bundle.zip',
          bytes: 39800000,
          summary:
            'Attached is the encrypted Q4 pricing matrix and client roster. Keep this quiet and delete after ingestion. Let us discuss the Staples acquisition offer tomorrow.',
        },
        {
          event_id: 'MAIL-304',
          timestamp: '2026-12-17T01:55:10Z',
          actor_user: 'd.schrute',
          actor_ip: '10.24.4.12',
          source_type: 'email',
          sender: 'd.schrute@dundermifflin.local',
          recipient: 'm.scott@dundermifflin.local',
          target_resource: 'm.scott@dundermifflin.local',
          action: 'EMAIL_SENT',
          subject: 'Nightly BeetDrive Security Backup Complete',
          summary: 'Michael, I backed up the Scranton sales ledger to my personal encrypted drive to protect against Stamford sabotage.',
        },
      ],
      null,
      2
    ),
  },
];

export const SAMPLE_STAMFORD_CASE_ARTIFACTS: SampleArtifactSpec[] = [
  {
    filename: 'stamford_auth_and_files.csv',
    sourceHint: 'auth',
    content: [
      'event_id,timestamp,actor_user,actor_ip,source_type,target_resource,action,bytes,status,location,device_id,summary',
      'ST-001,2026-12-16T10:12:00Z,k.filippelli,10.30.1.14,auth,VPN-Stamford-GW,VPN_LOGIN,0,SUCCESS,Stamford CT,DM-LT-301,Standard Stamford manager morning login',
      'ST-002,2026-12-16T11:20:00Z,k.filippelli,10.30.1.14,file_activity,Utica_Renewal_Forecast.xlsx,READ_FILE,650000,SUCCESS,Stamford CT,DM-LT-301,Reviewed Utica renewal forecast',
      'ST-003,2026-12-16T22:45:10Z,a.bernard,198.51.100.77,auth,VPN-Stamford-GW,VPN_LOGIN,0,FAILED,Boston Remote Hotel,DM-LT-312,Failed remote VPN authentication',
      'ST-004,2026-12-16T22:48:02Z,a.bernard,198.51.100.77,auth,VPN-Stamford-GW,VPN_LOGIN,0,SUCCESS,Boston Remote Hotel,DM-LT-312,Late-night Stamford VPN sign-in',
      'ST-005,2026-12-16T22:55:41Z,a.bernard,198.51.100.77,file_activity,Stamford_Contract_Margins_2026.xlsx,BULK_EXPORT,12800000,SUCCESS,Boston Remote Hotel,DM-LT-312,Bulk exported Stamford contract margins sheet',
      'ST-006,2026-12-16T23:02:19Z,a.bernard,198.51.100.77,network,dropbox.com/s/stamford-margins,EXTERNAL_UPLOAD,12800000,SUCCESS,Boston Remote Hotel,DM-LT-312,Uploaded Stamford contract margins to external cloud folder',
    ].join('\n'),
  },
  {
    filename: 'stamford_emails.json',
    sourceHint: 'email',
    content: JSON.stringify(
      [
        {
          event_id: 'ST-MAIL-1',
          timestamp: '2026-12-16T15:10:00Z',
          actor_user: 'k.filippelli',
          actor_ip: '10.30.1.14',
          source_type: 'email',
          sender: 'it-sso@dunder-miff1in.com',
          recipient: 'k.filippelli@dundermifflin.local',
          target_resource: 'k.filippelli@dundermifflin.local',
          action: 'EMAIL_RECEIVED',
          subject: 'URGENT: Password reset required before midnight',
          summary: 'Verify credentials immediately via the Stamford SSO portal link or account locks.',
        },
        {
          event_id: 'ST-MAIL-2',
          timestamp: '2026-12-16T23:05:44Z',
          actor_user: 'a.bernard',
          actor_ip: '198.51.100.77',
          source_type: 'email',
          sender: 'a.bernard@dundermifflin.local',
          recipient: 'external-rival@competitor-paper.com',
          target_resource: 'external-rival@competitor-paper.com',
          action: 'EMAIL_SENT',
          subject: 'Stamford Contract Margins — Keep this quiet',
          attachment: 'Stamford_Contract_Margins_2026.zip',
          bytes: 12800000,
          summary: 'Off the record copy of our Stamford margins and Q4 pricing offer. Delete after reading.',
        },
      ],
      null,
      2
    ),
  },
];

export const SAMPLE_CASES: SampleCaseDefinition[] = [
  {
    case_id: 'CASE-BW-2026-01',
    case_title: 'Branch Wars: Scranton & Stamford Sales Data Leak',
    description: 'Primary CP1 investigation covering 4 logs across Scranton & NY executive VPN, proxy, email, and file shares.',
    artifacts: SAMPLE_BRANCH_WARS_ARTIFACTS,
  },
  {
    case_id: 'CASE-ST-2026-02',
    case_title: 'Stamford Executive Phishing & Contract Margin Probe',
    description: 'Secondary regional investigation tracking off-hours Stamford contract margin egress and lookalike SSO phishing.',
    artifacts: SAMPLE_STAMFORD_CASE_ARTIFACTS,
  },
];
