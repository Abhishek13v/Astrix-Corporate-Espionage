import type {
  ActivityType,
  DetectionConfig,
  RuleDefinitionMetadata,
  RuleMatch,
  TelemetryEvent,
} from './types';

export const DEFAULT_DETECTION_CONFIG: DetectionConfig = {
  workingHoursStart: 8,
  workingHoursEnd: 19,
  failedLoginThreshold: 4,
  failedLoginWindowMinutes: 15,
  bulkDownloadFileThreshold: 10,
  bulkDownloadVolumeMbThreshold: 250,
  impossibleTravelKmThreshold: 800,
  trustedInternalDomains: ['leaktrace.corp', 'internal.leaktrace.ai'],
  trustedIpPrefixes: ['10.', '172.16.', '172.17.', '172.18.', '192.168.'],
  suspiciousWebmailDomains: [
    'proton.me',
    'protonmail.com',
    'gmail.com',
    'yahoo.com',
    'yandex.ru',
    'tutanota.com',
    'outlook.com',
  ],
};

export const ACTIVITY_LABELS: Record<ActivityType, string> = {
  LOGIN_FAILED: 'Failed Login Attempt',
  LOGIN_SUCCESS: 'Account Login',
  FILE_DOWNLOAD: 'File Download',
  EMAIL_FORWARD: 'Email Forwarding',
  USB_TRANSFER: 'Removable Media Transfer',
  PERMISSION_CHANGE: 'Access Permission Change',
  DB_QUERY: 'Database Query',
  AFTER_HOURS_ACCESS: 'Facility / Vault Access',
};

export const RULE_CATALOG: RuleDefinitionMetadata[] = [
  {
    ruleId: 'LT-R01',
    ruleName: 'Multiple Failed Login Attempts',
    category: 'FAILED_LOGINS',
    targetRiskLevel: 'High Risk',
    basePoints: 76,
    summary: 'Detects credential stuffing, brute-force bursts, or repeated authentication failures.',
    triggerCondition:
      'Failed attempt count >= 4 in a single burst or >= 4 failed logins per Employee ID within a 15-minute window.',
  },
  {
    ruleId: 'LT-R02',
    ruleName: 'Unusual Login Time',
    category: 'UNUSUAL_LOGIN_TIME',
    targetRiskLevel: 'Medium Risk',
    basePoints: 45,
    summary: 'Flags authentication events occurring outside approved corporate working hours (08:00–19:00) or on weekends.',
    triggerCondition:
      'Login hour < 08:00 or >= 19:00 (or Saturday/Sunday) without an approved maintenance override.',
  },
  {
    ruleId: 'LT-R03',
    ruleName: 'Bulk Confidential File Download',
    category: 'BULK_DOWNLOAD',
    targetRiskLevel: 'High Risk',
    basePoints: 82,
    summary: 'Identifies high-volume extraction of Confidential or Restricted intellectual property.',
    triggerCondition:
      'Confidential/Restricted download with >= 10 files or >= 250 MB payload volume.',
  },
  {
    ruleId: 'LT-R04',
    ruleName: 'Suspicious External Email Forwarding',
    category: 'EXTERNAL_EMAIL_FORWARDING',
    targetRiskLevel: 'High Risk',
    basePoints: 80,
    summary: 'Catches automated or manual forwarding of corporate documents to unapproved external domains.',
    triggerCondition:
      'Recipient domain outside trusted corporate domains, especially personal webmail or Confidential/Restricted attachments.',
  },
  {
    ruleId: 'LT-R05',
    ruleName: 'Unusual Employee Activity',
    category: 'UNUSUAL_ACTIVITY',
    targetRiskLevel: 'Medium Risk',
    basePoints: 48,
    summary: 'Monitors role-mismatched access, impossible travel jumps, unapproved USB transfers, and privilege changes.',
    triggerCondition:
      'Cross-department role mismatch, >= 800 km travel anomaly, external IP on sensitive operations, or privilege escalation.',
  },
];

export function isTrustedIp(ipAddress: string, config: DetectionConfig): boolean {
  const trimmed = ipAddress.trim();
  return config.trustedIpPrefixes.some((prefix) => trimmed.startsWith(prefix));
}

export function extractEmailDomain(email?: string): string | null {
  if (!email) return null;
  const atIndex = email.lastIndexOf('@');
  if (atIndex === -1 || atIndex === email.length - 1) return null;
  return email.slice(atIndex + 1).trim().toLowerCase();
}

/**
 * Extracts local-to-event hour and weekday from an ISO timestamp.
 * Preserves explicit numeric offset if present (e.g. "-08:00") so evaluation
 * reflects the employee's actual timestamp wall-clock hour rather than test runner timezone.
 */
export function getTimestampClockParts(isoTimestamp: string): {
  hour: number;
  dayOfWeek: number;
  epochMs: number;
} {
  const epochMs = Date.parse(isoTimestamp);
  const offsetMatch = isoTimestamp.match(/T(\d{2}):(\d{2})/);
  const date = new Date(Number.isNaN(epochMs) ? Date.now() : epochMs);

  // If the timestamp specifies an explicit timezone offset (e.g. +05:30 or -08:00),
  // use the wall-clock hour encoded in the ISO string and compute weekday by shifting UTC.
  const tzOffsetMatch = isoTimestamp.match(/([+-])(\d{2}):(\d{2})$/);
  if (offsetMatch && tzOffsetMatch && !Number.isNaN(epochMs)) {
    const sign = tzOffsetMatch[1] === '+' ? 1 : -1;
    const offsetMinutes = sign * (parseInt(tzOffsetMatch[2], 10) * 60 + parseInt(tzOffsetMatch[3], 10));
    const shifted = new Date(epochMs + offsetMinutes * 60_000);
    return {
      hour: shifted.getUTCHours(),
      dayOfWeek: shifted.getUTCDay(),
      epochMs,
    };
  }

  return {
    hour: date.getUTCHours(),
    dayOfWeek: date.getUTCDay(),
    epochMs: Number.isNaN(epochMs) ? 0 : epochMs,
  };
}

/**
 * Evaluates all 5 LEAKTRACE AI rules against a single TelemetryEvent,
 * optionally correlating against surrounding events in the same batch.
 */
export function evaluateEventRules(
  event: TelemetryEvent,
  contextEvents: TelemetryEvent[],
  config: DetectionConfig
): RuleMatch[] {
  const matches: RuleMatch[] = [];
  const externalIp = !isTrustedIp(event.ipAddress, config);
  const clock = getTimestampClockParts(event.timestamp);
  const { details } = event;

  // 1. Multiple Failed Login Attempts (LT-R01)
  if (event.activityType === 'LOGIN_FAILED') {
    const reportedCount = details.failedAttemptCount ?? 1;
    const windowMs = config.failedLoginWindowMinutes * 60_000;
    const correlatedCount = contextEvents.filter((candidate) => {
      if (candidate.employeeId !== event.employeeId || candidate.activityType !== 'LOGIN_FAILED') {
        return false;
      }
      const candidateMs = Date.parse(candidate.timestamp);
      if (Number.isNaN(candidateMs) || clock.epochMs === 0) return false;
      return Math.abs(clock.epochMs - candidateMs) <= windowMs;
    }).length;

    const effectiveAttempts = Math.max(reportedCount, correlatedCount);
    if (effectiveAttempts >= config.failedLoginThreshold) {
      const extraPoints =
        Math.min(14, (effectiveAttempts - config.failedLoginThreshold) * 3) + (externalIp ? 6 : 0);
      matches.push({
        ruleId: 'LT-R01',
        ruleName: 'Multiple Failed Login Attempts',
        category: 'FAILED_LOGINS',
        points: Math.min(96, 76 + extraPoints),
        severity: 'High Risk',
        reason: `${effectiveAttempts} failed login attempts detected${
          externalIp ? ` from external IP ${event.ipAddress}` : ''
        } within ${config.failedLoginWindowMinutes} minutes.`,
      });
    }
  }

  // 2. Unusual Login Times Outside Working Hours (LT-R02)
  if (
    (event.activityType === 'LOGIN_SUCCESS' || event.activityType === 'LOGIN_FAILED') &&
    !details.offHoursOverrideApproved
  ) {
    const isWeekend = clock.dayOfWeek === 0 || clock.dayOfWeek === 6;
    const isOutsideHours =
      clock.hour < config.workingHoursStart || clock.hour >= config.workingHoursEnd;

    if (isOutsideHours || isWeekend) {
      const hourFormatted = `${String(clock.hour).padStart(2, '0')}:00`;
      const timingReason = isWeekend
        ? `Weekend authentication outside business schedule (${hourFormatted})`
        : `Authentication outside working hours (${config.workingHoursStart}:00–${config.workingHoursEnd}:00, observed at ~${hourFormatted})`;

      matches.push({
        ruleId: 'LT-R02',
        ruleName: 'Unusual Login Time',
        category: 'UNUSUAL_LOGIN_TIME',
        points: externalIp ? 54 : 45,
        severity: 'Medium Risk',
        reason: externalIp ? `${timingReason} via external IP ${event.ipAddress}.` : `${timingReason}.`,
      });
    }
  }

  // 3. Bulk Confidential File Downloads (LT-R03)
  if (event.activityType === 'FILE_DOWNLOAD') {
    const classification = details.classification ?? 'INTERNAL';
    const isSensitive = classification === 'CONFIDENTIAL' || classification === 'RESTRICTED';
    const fileCount = details.fileCount ?? 1;
    const volumeMb = details.dataVolumeMb ?? 0;

    if (
      isSensitive &&
      (fileCount >= config.bulkDownloadFileThreshold || volumeMb >= config.bulkDownloadVolumeMbThreshold)
    ) {
      const restrictedBonus = classification === 'RESTRICTED' ? 8 : 0;
      const externalBonus = externalIp ? 6 : 0;
      const volumeBonus = volumeMb >= config.bulkDownloadVolumeMbThreshold * 2 ? 4 : 0;
      matches.push({
        ruleId: 'LT-R03',
        ruleName: 'Bulk Confidential File Download',
        category: 'BULK_DOWNLOAD',
        points: Math.min(98, 80 + restrictedBonus + externalBonus + volumeBonus),
        severity: 'High Risk',
        reason: `Bulk download of ${fileCount} ${classification.toLowerCase()} files (${volumeMb} MB)${
          event.resource ? ` from ${event.resource}` : ''
        }.`,
      });
    }
  }

  // 4. Suspicious External Email Forwarding (LT-R04)
  if (event.activityType === 'EMAIL_FORWARD') {
    const recipientDomain = extractEmailDomain(details.externalRecipient);
    const domainIsExternal =
      details.isExternalDomain === true ||
      (recipientDomain !== null && !config.trustedInternalDomains.includes(recipientDomain));

    if (domainIsExternal) {
      const isWebmail =
        recipientDomain !== null && config.suspiciousWebmailDomains.includes(recipientDomain);
      const isSensitive =
        details.classification === 'CONFIDENTIAL' || details.classification === 'RESTRICTED';
      const points =
        76 + (isWebmail ? 8 : 0) + (isSensitive ? 10 : 0) + (externalIp ? 4 : 0);

      matches.push({
        ruleId: 'LT-R04',
        ruleName: 'Suspicious External Email Forwarding',
        category: 'EXTERNAL_EMAIL_FORWARDING',
        points: Math.min(98, points),
        severity: 'High Risk',
        reason: `Forwarded ${
          isSensitive ? `${details.classification?.toLowerCase()} ` : ''
        }email payload to external recipient ${details.externalRecipient ?? 'unknown domain'}${
          isWebmail ? ' (unmanaged webmail provider)' : ''
        }.`,
      });
    }
  }

  // 5. Unusual Employee Activity (LT-R05)
  const anomalySignals: string[] = [];
  let anomalyPoints = 0;

  if (details.roleMismatch) {
    anomalySignals.push('access outside assigned department/role scope');
    anomalyPoints += 42;
  }

  if ((details.impossibleTravelKm ?? 0) >= config.impossibleTravelKmThreshold) {
    anomalySignals.push(
      `impossible travel velocity (${details.impossibleTravelKm} km jump from previous session)`
    );
    anomalyPoints += 48;
  }

  if (event.activityType === 'USB_TRANSFER') {
    const isSensitive =
      details.classification === 'CONFIDENTIAL' || details.classification === 'RESTRICTED';
    anomalySignals.push(
      `unapproved removable media transfer (${details.dataVolumeMb ?? 0} MB${
        isSensitive ? `, ${details.classification?.toLowerCase()}` : ''
      })`
    );
    anomalyPoints += isSensitive ? 58 : 44;
  }

  if (event.activityType === 'PERMISSION_CHANGE' && details.privilegeEscalation) {
    anomalySignals.push('unauthorized privilege escalation or vault share modification');
    anomalyPoints += 52;
  }

  if (
    (event.activityType === 'DB_QUERY' || event.activityType === 'AFTER_HOURS_ACCESS') &&
    externalIp &&
    !details.roleMismatch
  ) {
    anomalySignals.push(`sensitive ${ACTIVITY_LABELS[event.activityType].toLowerCase()} from external IP`);
    anomalyPoints += 42;
  }

  if (anomalySignals.length > 0) {
    const cappedAnomalyPoints = Math.min(68, anomalyPoints);
    matches.push({
      ruleId: 'LT-R05',
      ruleName: 'Unusual Employee Activity',
      category: 'UNUSUAL_ACTIVITY',
      points: cappedAnomalyPoints,
      severity: 'Medium Risk',
      reason: `Anomalous behavior flagged: ${anomalySignals.join('; ')}.`,
    });
  }

  return matches;
}
