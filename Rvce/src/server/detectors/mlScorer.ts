import type {
  DetectionPolicyConfig,
  ForensicAlert,
  ForensicEvent,
  SeverityLevel,
  UserBaselineProfile,
} from '../../types/forensics.ts';

export interface MlEvaluationResult {
  alerts: ForensicAlert[];
  userBaselines: UserBaselineProfile[];
  emailNlpScoresByUser: Map<string, number>;
  modelsCount: number;
  eventsScoredByStage2: number;
  estimatedComputeSavedPct: number;
}

const EMPLOYEE_DIRECTORY: Record<
  string,
  {
    display_name: string;
    role: string;
    department: string;
    branch: string;
    avg_bytes: number;
    avg_off_hours: number;
    avg_reads: number;
  }
> = {
  'r.howard': {
    display_name: 'Ryan Howard',
    role: 'VP Regional Sales Ops',
    department: 'Corporate Strategy',
    branch: 'New York / Scranton',
    avg_bytes: 1_800_000,
    avg_off_hours: 0.4,
    avg_reads: 3,
  },
  'd.schrute': {
    display_name: 'Dwight Schrute',
    role: 'Senior Account Executive',
    department: 'Sales',
    branch: 'Scranton',
    avg_bytes: 2_400_000,
    avg_off_hours: 0.6,
    avg_reads: 4,
  },
  'j.halpert': {
    display_name: 'Jim Halpert',
    role: 'Co-Manager Sales',
    department: 'Sales',
    branch: 'Stamford / Scranton',
    avg_bytes: 2_100_000,
    avg_off_hours: 0.2,
    avg_reads: 3,
  },
  'p.beesly': {
    display_name: 'Pam Beesly',
    role: 'Office Administrator',
    department: 'Administration',
    branch: 'Scranton',
    avg_bytes: 950_000,
    avg_off_hours: 0.1,
    avg_reads: 1,
  },
  'o.martinez': {
    display_name: 'Oscar Martinez',
    role: 'Senior Accountant',
    department: 'Accounting',
    branch: 'Scranton',
    avg_bytes: 3_200_000,
    avg_off_hours: 0.3,
    avg_reads: 5,
  },
  's.hudson': {
    display_name: 'Stanley Hudson',
    role: 'Account Executive',
    department: 'Sales',
    branch: 'Scranton',
    avg_bytes: 1_600_000,
    avg_off_hours: 0.0,
    avg_reads: 2,
  },
  'a.bernard': {
    display_name: 'Andy Bernard',
    role: 'Regional Director of Sales',
    department: 'Sales',
    branch: 'Stamford',
    avg_bytes: 1_900_000,
    avg_off_hours: 0.3,
    avg_reads: 3,
  },
  'k.filippelli': {
    display_name: 'Karen Filippelli',
    role: 'Regional Manager',
    department: 'Management',
    branch: 'Utica / Stamford',
    avg_bytes: 2_200_000,
    avg_off_hours: 0.2,
    avg_reads: 4,
  },
};

export function getEmployeeMetadata(actorUser: string) {
  const key = actorUser.toLowerCase();
  return (
    EMPLOYEE_DIRECTORY[key] ?? {
      display_name: actorUser
        .split(/[._-]/)
        .map((p) => (p ? p[0].toUpperCase() + p.slice(1) : ''))
        .join(' '),
      role: 'Staff Member',
      department: 'Operations',
      branch: 'Regional',
      avg_bytes: 1_500_000,
      avg_off_hours: 0.3,
      avg_reads: 2,
    }
  );
}

function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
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

const NLP_COVERT_TERMS: Array<{ term: RegExp; weight: number; label: string }> = [
  { term: /confidential|pricing\s*matrix|client\s*roster|margins|contract/i, weight: 0.28, label: 'Confidential sales terminology' },
  { term: /staples|competitor|rival|acquisition|offer/i, weight: 0.26, label: 'Competitor / external transfer reference' },
  { term: /delete\s*after|off\s*the\s*record|keep\s*this\s*quiet|burn|private\s*drop/i, weight: 0.32, label: 'Covert concealment phrasing' },
  { term: /urgent|immediately|verify\s*credentials|password\s*reset|payroll\s*update|expires/i, weight: 0.24, label: 'Credential phishing urgency lure' },
  { term: /zip|encrypted|archive|attached/i, weight: 0.16, label: 'Attachment / archive payload indicator' },
];

export function runMlAndNlpScorers(
  events: ForensicEvent[],
  stage1FlaggedIds: Set<string>,
  policy: DetectionPolicyConfig
): MlEvaluationResult {
  const alerts: ForensicAlert[] = [];
  const userBaselines: UserBaselineProfile[] = [];
  const emailNlpScoresByUser = new Map<string, number>();

  const eventsByUser = new Map<string, ForensicEvent[]>();
  for (const evt of events) {
    const list = eventsByUser.get(evt.actor_user) ?? [];
    list.push(evt);
    eventsByUser.set(evt.actor_user, list);
  }

  let mlSeq = 1;
  let eventsScoredByStage2 = 0;

  // Stage 2A: Behavioral Outlier Model (Internal Activities)
  for (const [user, userEvents] of eventsByUser.entries()) {
    const meta = getEmployeeMetadata(user);
    const hasStage1Hit = userEvents.some((e) => stage1FlaggedIds.has(e.event_id));
    const observedBytes = userEvents.reduce((acc, e) => acc + (e.payload.bytes ?? 0), 0);
    const observedOffHours = userEvents.filter((e) =>
      isOffHours(e.timestamp, policy.off_hours_start_utc, policy.off_hours_end_utc)
    ).length;
    const observedConfidentialReads = userEvents.filter((e) =>
      /pricing|client_roster|key_accounts|margin|confidential|q4_sales|executive|contract/i.test(
        e.target_resource
      )
    ).length;

    let candidateForStage2 = true;
    if (policy.two_stage_mode === 'strict_rule_gate') {
      candidateForStage2 = hasStage1Hit;
    } else if (policy.two_stage_mode === 'balanced_two_stage') {
      candidateForStage2 =
        hasStage1Hit || observedBytes > meta.avg_bytes * 2 || observedOffHours >= 2;
    }

    if (!candidateForStage2) {
      userBaselines.push({
        actor_user: user,
        role: meta.role,
        department: meta.department,
        branch: meta.branch,
        avg_daily_bytes: meta.avg_bytes,
        observed_bytes: observedBytes,
        avg_off_hours_events: meta.avg_off_hours,
        observed_off_hours_events: observedOffHours,
        avg_confidential_reads: meta.avg_reads,
        observed_confidential_reads: observedConfidentialReads,
        anomaly_score: 0.08,
      });
      continue;
    }

    eventsScoredByStage2 += userEvents.length;

    const bytesRatio = observedBytes / Math.max(meta.avg_bytes, 1);
    const offHoursDelta = Math.max(0, observedOffHours - meta.avg_off_hours);
    const confRatio = observedConfidentialReads / Math.max(meta.avg_reads, 1);
    const uniqueIps = new Set(userEvents.map((e) => e.actor_ip)).size;

    const zComposite =
      0.42 * Math.min(bytesRatio / 4, 3) +
      0.32 * Math.min(offHoursDelta / 1.5, 3) +
      0.26 * Math.min(confRatio / 2, 3) +
      (uniqueIps > 2 ? 0.55 : 0) -
      1.65;

    const anomalyScore = Number(Math.min(0.99, Math.max(0.05, sigmoid(zComposite * 1.45))).toFixed(2));

    userBaselines.push({
      actor_user: user,
      role: meta.role,
      department: meta.department,
      branch: meta.branch,
      avg_daily_bytes: meta.avg_bytes,
      observed_bytes: observedBytes,
      avg_off_hours_events: meta.avg_off_hours,
      observed_off_hours_events: observedOffHours,
      avg_confidential_reads: meta.avg_reads,
      observed_confidential_reads: observedConfidentialReads,
      anomaly_score: anomalyScore,
    });

    if (policy.enable_vector_internal && anomalyScore >= policy.ml_anomaly_threshold) {
      const attributions = [
        {
          signal: `Transfer volume ${bytesRatio.toFixed(1)}x baseline (${(
            observedBytes / 1_000_000
          ).toFixed(1)} MB)`,
          contribution: Number(Math.min(0.55, bytesRatio * 0.08).toFixed(2)),
        },
        {
          signal: `Off-hours cadence (${observedOffHours} events vs ${meta.avg_off_hours} baseline)`,
          contribution: Number(Math.min(0.35, offHoursDelta * 0.1).toFixed(2)),
        },
        {
          signal: `Confidential asset touches (${observedConfidentialReads} vs ${meta.avg_reads} baseline)`,
          contribution: Number(Math.min(0.3, confRatio * 0.09).toFixed(2)),
        },
      ].sort((a, b) => b.contribution - a.contribution);

      const severity: SeverityLevel =
        anomalyScore >= 0.85 ? 'Critical' : anomalyScore >= 0.7 ? 'High' : 'Medium';

      const latest = userEvents[userEvents.length - 1];
      const highSignalEvents = userEvents
        .filter((e) => stage1FlaggedIds.has(e.event_id) || (e.payload.bytes ?? 0) > 1_000_000)
        .slice(0, 6);

      alerts.push({
        alert_id: `ALT-ML-${String(mlSeq++).padStart(4, '0')}`,
        rule_or_model: 'MODEL-IF-01: Behavioral Outlier Scorer',
        stage: 'Stage 2: ML/NLP Scorer',
        vector: 'Internal Activities',
        severity,
        confidence: anomalyScore,
        reason: `Per-user behavioral anomaly score ${anomalyScore.toFixed(2)} (>= ${policy.ml_anomaly_threshold.toFixed(
          2
        )} threshold) driven by ${bytesRatio.toFixed(1)}x baseline transfer volume and ${observedOffHours} off-hours events.`,
        feature_attributions: attributions,
        linked_event_ids: (highSignalEvents.length > 0 ? highSignalEvents : userEvents.slice(0, 3)).map(
          (e) => e.event_id
        ),
        actor_user: user,
        actor_ip: latest.actor_ip,
        timestamp: latest.timestamp,
        triage_status: 'Open',
      });
    }
  }

  // Stage 2B: NLP Email & Phishing / Covert Intent Scorer
  const emailEvents = events.filter((e) => e.source_type === 'email');
  for (const email of emailEvents) {
    if (
      policy.two_stage_mode === 'strict_rule_gate' &&
      !stage1FlaggedIds.has(email.event_id)
    ) {
      continue;
    }

    eventsScoredByStage2 += 1;
    const textCorpus = `${email.payload.subject ?? ''} ${email.payload.summary} ${
      email.payload.attachment ?? ''
    } ${email.payload.recipient ?? ''}`;

    let rawScore = 0.06;
    const matchedReasons: Array<{ signal: string; contribution: number }> = [];
    const matchedPhrases: string[] = [];

    for (const rule of NLP_COVERT_TERMS) {
      const m = textCorpus.match(rule.term);
      if (m) {
        rawScore += rule.weight;
        matchedReasons.push({ signal: rule.label, contribution: rule.weight });
        matchedPhrases.push(m[0]);
      }
    }

    const recipient = email.payload.recipient ?? email.target_resource;
    if (recipient && !recipient.endsWith('@dundermifflin.local') && recipient.includes('@')) {
      rawScore += 0.22;
      matchedReasons.push({ signal: `External recipient (${recipient})`, contribution: 0.22 });
      matchedPhrases.push(recipient);
    }

    const nlpScore = Number(Math.min(0.98, rawScore).toFixed(2));
    const prevBest = emailNlpScoresByUser.get(email.actor_user) ?? 0;
    if (nlpScore > prevBest) {
      emailNlpScoresByUser.set(email.actor_user, nlpScore);
    }

    if (policy.enable_vector_email && nlpScore >= policy.nlp_email_threshold) {
      alerts.push({
        alert_id: `ALT-ML-${String(mlSeq++).padStart(4, '0')}`,
        rule_or_model: 'MODEL-NLP-02: Covert Intent & Phishing Classifier',
        stage: 'Stage 2: ML/NLP Scorer',
        vector: 'Suspicious Emails',
        severity: nlpScore >= 0.8 ? 'Critical' : nlpScore >= 0.65 ? 'High' : 'Medium',
        confidence: nlpScore,
        reason: `NLP email risk score ${nlpScore.toFixed(2)} (>= ${policy.nlp_email_threshold.toFixed(
          2
        )} cutoff) for message "${email.payload.subject ?? email.payload.summary.slice(0, 48)}".`,
        feature_attributions: matchedReasons.sort((a, b) => b.contribution - a.contribution).slice(0, 4),
        matched_phrases: Array.from(new Set(matchedPhrases)),
        linked_event_ids: [email.event_id],
        actor_user: email.actor_user,
        actor_ip: email.actor_ip,
        timestamp: email.timestamp,
        triage_status: 'Open',
      });
    }
  }

  const totalUnits = Math.max(events.length + emailEvents.length, 1);
  const skippedUnits = Math.max(0, totalUnits - eventsScoredByStage2);
  const estimatedComputeSavedPct =
    policy.two_stage_mode === 'deep_full_scan'
      ? 0
      : Number(((skippedUnits / totalUnits) * 100).toFixed(1));

  return {
    alerts,
    userBaselines,
    emailNlpScoresByUser,
    modelsCount: 2,
    eventsScoredByStage2,
    estimatedComputeSavedPct,
  };
}
