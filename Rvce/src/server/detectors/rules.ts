import type {
  DetectionPolicyConfig,
  ForensicAlert,
  ForensicEvent,
  SeverityLevel,
  ThreatVector,
} from '../../types/forensics.ts';

export interface RuleEvaluationResult {
  alerts: ForensicAlert[];
  stage1FlaggedEventIds: Set<string>;
  rulesCount: number;
}

const SENSITIVE_ASSET_REGEX =
  /pricing|client_roster|key_accounts|margin|confidential|q4_sales|pipeline_forecast|compensation|executive|contract/i;

const EXTERNAL_COMPETITOR_OR_ANON_REGEX =
  /@(competitor|staples-intel|proton\.me|tutanota|guerrillamail|temp-mail|yahoo\.com|gmail\.com|external-rival)/i;

const ARCHIVE_STAGING_REGEX = /\.(zip|7z|tar\.gz|rar)$/i;

function makeAlert(params: {
  idx: number;
  rule: string;
  vector: ThreatVector;
  severity: SeverityLevel;
  confidence: number;
  reason: string;
  attributions: Array<{ signal: string; contribution: number }>;
  matchedPhrases?: string[];
  event: ForensicEvent;
}): ForensicAlert {
  return {
    alert_id: `ALT-R-${String(params.idx).padStart(4, '0')}`,
    rule_or_model: params.rule,
    stage: 'Stage 1: Rule Engine',
    vector: params.vector,
    severity: params.severity,
    confidence: Number(params.confidence.toFixed(2)),
    reason: params.reason,
    feature_attributions: params.attributions,
    matched_phrases: params.matchedPhrases,
    linked_event_ids: [params.event.event_id],
    actor_user: params.event.actor_user,
    actor_ip: params.event.actor_ip,
    timestamp: params.event.timestamp,
    triage_status: 'Open',
  };
}

function isOffHours(isoTimestamp: string, startHour: number, endHour: number): boolean {
  const dt = new Date(isoTimestamp);
  if (Number.isNaN(dt.getTime())) return false;
  const hour = dt.getUTCHours();
  if (startHour > endHour) {
    return hour >= startHour || hour < endHour;
  }
  return hour >= startHour && hour < endHour;
}

export function runRuleBasedDetectors(
  events: ForensicEvent[],
  policy: DetectionPolicyConfig
): RuleEvaluationResult {
  const alerts: ForensicAlert[] = [];
  const flagged = new Set<string>();
  let alertSeq = 1;
  let activeRules = 0;

  const confByteLimit = policy.confidential_mb_threshold * 1_000_000;

  if (policy.enable_vector_access) {
    activeRules += 3;
    const failedAuthByUser = new Map<string, ForensicEvent[]>();
    for (const evt of events) {
      if (
        evt.source_type === 'auth' &&
        (evt.action.toUpperCase().includes('FAIL') || evt.payload.status?.toLowerCase() === 'failed')
      ) {
        const list = failedAuthByUser.get(evt.actor_user) ?? [];
        list.push(evt);
        failedAuthByUser.set(evt.actor_user, list);
      }
    }

    for (const [user, fails] of failedAuthByUser.entries()) {
      if (fails.length >= 3) {
        const latest = fails[fails.length - 1];
        fails.forEach((f) => flagged.add(f.event_id));
        alerts.push({
          alert_id: `ALT-R-${String(alertSeq++).padStart(4, '0')}`,
          rule_or_model: 'RULE-AUTH-01: Credential Brute-Force Burst',
          stage: 'Stage 1: Rule Engine',
          vector: 'Unauthorised Access',
          severity: 'High',
          confidence: 0.91,
          reason: `${fails.length} consecutive failed authentication attempts detected for ${user} from ${latest.actor_ip}.`,
          feature_attributions: [
            { signal: `Failed auth count (${fails.length})`, contribution: 0.65 },
            { signal: `Source IP ${latest.actor_ip}`, contribution: 0.26 },
          ],
          linked_event_ids: fails.map((f) => f.event_id),
          actor_user: user,
          actor_ip: latest.actor_ip,
          timestamp: latest.timestamp,
          triage_status: 'Open',
        });
      }
    }
  }

  if (policy.enable_vector_confidential) activeRules += 2;
  if (policy.enable_vector_internal) activeRules += 2;
  if (policy.enable_vector_email) activeRules += 2;

  for (const evt of events) {
    const actionUpper = evt.action.toUpperCase();
    const bytes = evt.payload.bytes ?? 0;
    const target = evt.target_resource;
    const summary = evt.payload.summary;

    // 1. Unauthorised Access
    if (
      policy.enable_vector_access &&
      evt.source_type === 'auth' &&
      isOffHours(evt.timestamp, policy.off_hours_start_utc, policy.off_hours_end_utc) &&
      !actionUpper.includes('FAIL')
    ) {
      flagged.add(evt.event_id);
      const abnormalIp = !evt.actor_ip.startsWith('10.');
      alerts.push(
        makeAlert({
          idx: alertSeq++,
          rule: 'RULE-AUTH-02: Off-Hours Remote Session',
          vector: 'Unauthorised Access',
          severity: abnormalIp ? 'Critical' : 'High',
          confidence: abnormalIp ? 0.94 : 0.82,
          reason: `Off-hours authentication (${evt.timestamp.slice(11, 16)} UTC, window ${String(
            policy.off_hours_start_utc
          ).padStart(2, '0')}:00–${String(policy.off_hours_end_utc).padStart(2, '0')}:00) on ${target} from ${
            abnormalIp ? 'external IP ' : 'internal IP '
          }${evt.actor_ip}${evt.payload.location ? ` (${evt.payload.location})` : ''}.`,
          attributions: [
            { signal: 'Off-hours policy window match', contribution: 0.54 },
            { signal: abnormalIp ? 'Non-corporate external IP' : 'Remote VPN session', contribution: 0.4 },
          ],
          event: evt,
        })
      );
    }

    if (
      policy.enable_vector_access &&
      (actionUpper.includes('PRIVILEGE') ||
        actionUpper.includes('SUDO') ||
        /executive|board_room|admin_vault/i.test(target))
    ) {
      flagged.add(evt.event_id);
      alerts.push(
        makeAlert({
          idx: alertSeq++,
          rule: 'RULE-AUTH-03: Restricted Share / Privilege Escalation',
          vector: 'Unauthorised Access',
          severity: 'High',
          confidence: 0.88,
          reason: `Attempted privileged action (${evt.action}) targeting restricted resource "${target}".`,
          attributions: [
            { signal: 'Restricted executive path', contribution: 0.58 },
            { signal: `Action ${evt.action}`, contribution: 0.3 },
          ],
          event: evt,
        })
      );
    }

    // 2. Confidential Information
    if (
      policy.enable_vector_confidential &&
      (evt.source_type === 'file_activity' || evt.source_type === 'network') &&
      (SENSITIVE_ASSET_REGEX.test(target) || SENSITIVE_ASSET_REGEX.test(summary)) &&
      (bytes >= confByteLimit ||
        actionUpper.includes('EXPORT') ||
        actionUpper.includes('UPLOAD') ||
        actionUpper.includes('EXFIL') ||
        actionUpper.includes('DOWNLOAD'))
    ) {
      flagged.add(evt.event_id);
      const isOutbound =
        evt.source_type === 'network' ||
        actionUpper.includes('UPLOAD') ||
        actionUpper.includes('POST') ||
        /mega\.nz|drive\.|dropbox|transfer\.sh|proton/i.test(target);

      alerts.push(
        makeAlert({
          idx: alertSeq++,
          rule: isOutbound
            ? 'RULE-EXFIL-01: External Confidential Data Egress'
            : 'RULE-EXFIL-02: Bulk Confidential Sales Export',
          vector: 'Confidential Information',
          severity: isOutbound || bytes >= confByteLimit * 3 ? 'Critical' : 'High',
          confidence: isOutbound ? 0.96 : 0.87,
          reason: `${
            isOutbound ? 'Outbound external transfer' : 'Bulk extraction'
          } involving confidential sales asset "${target}" (${(bytes / 1_000_000).toFixed(
            1
          )} MB vs ${policy.confidential_mb_threshold} MB threshold).`,
          attributions: [
            { signal: 'Confidential sales asset match', contribution: 0.52 },
            {
              signal: `Payload volume (${(bytes / 1_000_000).toFixed(1)} MB)`,
              contribution: 0.44,
            },
          ],
          event: evt,
        })
      );
    }

    // 3. Internal Activities
    if (
      policy.enable_vector_internal &&
      evt.source_type === 'file_activity' &&
      (ARCHIVE_STAGING_REGEX.test(target) ||
        actionUpper.includes('ARCHIVE') ||
        actionUpper.includes('USB') ||
        actionUpper.includes('CLEAR_LOG') ||
        actionUpper.includes('DELETE_AUDIT'))
    ) {
      flagged.add(evt.event_id);
      const isTamper = actionUpper.includes('CLEAR') || actionUpper.includes('DELETE_AUDIT');
      alerts.push(
        makeAlert({
          idx: alertSeq++,
          rule: isTamper
            ? 'RULE-INT-01: Forensic Evasion / Log Tampering'
            : 'RULE-INT-02: Staging Archive / Removable Media Copy',
          vector: 'Internal Activities',
          severity: isTamper ? 'Critical' : 'High',
          confidence: isTamper ? 0.97 : 0.85,
          reason: isTamper
            ? `Audit evasion command "${evt.action}" executed against "${target}" to conceal activity.`
            : `Suspicious staging operation (${evt.action}) creating/moving "${target}" outside standard workflow.`,
          attributions: [
            {
              signal: isTamper ? 'Audit trail destruction attempt' : 'Archive / USB staging signature',
              contribution: 0.72,
            },
            { signal: `Actor ${evt.actor_user}`, contribution: 0.2 },
          ],
          event: evt,
        })
      );
    }

    // 4. Suspicious Emails
    if (policy.enable_vector_email && evt.source_type === 'email') {
      const recipient = evt.payload.recipient || target;
      const sender = evt.payload.sender || evt.actor_user;
      const subject = evt.payload.subject || '';
      const attachment = evt.payload.attachment || '';

      const externalHit = EXTERNAL_COMPETITOR_OR_ANON_REGEX.test(recipient);
      const spoofHit =
        /dunder-miff1in|dundermiffIin|exec-hr-portal|urgent.*password|verify.*payroll|sso-reauth/i.test(
          `${sender} ${subject}`
        );
      const sensitiveAttachment =
        SENSITIVE_ASSET_REGEX.test(attachment) || ARCHIVE_STAGING_REGEX.test(attachment);

      if (externalHit || spoofHit || sensitiveAttachment) {
        flagged.add(evt.event_id);
        const matchedPhrases: string[] = [];
        if (spoofHit) matchedPhrases.push(sender, 'verify', 'urgent');
        if (externalHit) matchedPhrases.push(recipient);
        if (sensitiveAttachment && attachment) matchedPhrases.push(attachment);

        alerts.push(
          makeAlert({
            idx: alertSeq++,
            rule: spoofHit
              ? 'RULE-MAIL-01: Lookalike Domain / Credential Phishing'
              : 'RULE-MAIL-02: Covert External Email Exfiltration',
            vector: 'Suspicious Emails',
            severity: externalHit && sensitiveAttachment ? 'Critical' : 'High',
            confidence: externalHit && sensitiveAttachment ? 0.95 : 0.84,
            reason: spoofHit
              ? `Spoofed sender "${sender}" sent phishing lure ("${subject}") targeting ${recipient}.`
              : `Email sent to external address "${recipient}" with ${
                  attachment ? `attachment "${attachment}"` : `subject "${subject}"`
                }.`,
            attributions: [
              {
                signal: externalHit ? 'External / anonymous recipient domain' : 'Lookalike domain pattern',
                contribution: 0.52,
              },
              {
                signal: sensitiveAttachment ? `Sensitive attachment (${attachment})` : 'Urgency / covert indicator',
                contribution: 0.41,
              },
            ],
            matchedPhrases,
            event: evt,
          })
        );
      }
    }
  }

  return {
    alerts,
    stage1FlaggedEventIds: flagged,
    rulesCount: activeRules,
  };
}
