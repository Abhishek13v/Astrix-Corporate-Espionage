import type {
  AlertTriageStatus,
  DetectionPolicyConfig,
  ForensicAlert,
  ForensicEvent,
  GraphEdge,
  GraphNode,
  KillChainPhaseStatus,
  SdgMetrics,
  SuspectDisposition,
  SuspectLead,
  ThreatVector,
} from '../../types/forensics.ts';
import { getEmployeeMetadata, type MlEvaluationResult } from '../detectors/mlScorer.ts';
import type { RuleEvaluationResult } from '../detectors/rules.ts';

const ALL_VECTORS: ThreatVector[] = [
  'Confidential Information',
  'Suspicious Emails',
  'Unauthorised Access',
  'Internal Activities',
];

export function correlateCase(params: {
  events: ForensicEvent[];
  ruleResult: RuleEvaluationResult;
  mlResult: MlEvaluationResult;
  policy: DetectionPolicyConfig;
  alertTriageMap: Map<string, { status: AlertTriageStatus; note?: string }>;
  suspectDispositionMap: Map<string, SuspectDisposition>;
  suspectNotesMap?: Map<string, string>;
  artifactsCount: number;
  verifiedArtifactsCount: number;
  auditEntriesCount: number;
  pipelineDurationMs: number;
}): {
  alerts: ForensicAlert[];
  suspects: SuspectLead[];
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  sdgMetrics: SdgMetrics;
} {
  const {
    events,
    ruleResult,
    mlResult,
    policy,
    alertTriageMap,
    suspectDispositionMap,
    suspectNotesMap,
    artifactsCount,
    verifiedArtifactsCount,
    auditEntriesCount,
    pipelineDurationMs,
  } = params;

  const mergedAlerts = [...ruleResult.alerts, ...mlResult.alerts].map((alt) => {
    const triage = alertTriageMap.get(alt.alert_id);
    if (!triage) return alt;
    return {
      ...alt,
      triage_status: triage.status,
      triage_note: triage.note,
    };
  });

  const alerts = mergedAlerts.sort((a, b) => {
    const sevRank = { Critical: 4, High: 3, Medium: 2, Low: 1 };
    if (sevRank[b.severity] !== sevRank[a.severity]) {
      return sevRank[b.severity] - sevRank[a.severity];
    }
    return b.confidence - a.confidence;
  });

  const baselineMap = new Map(mlResult.userBaselines.map((b) => [b.actor_user, b]));
  const eventsByUser = new Map<string, ForensicEvent[]>();
  const alertsByUser = new Map<string, ForensicAlert[]>();

  for (const evt of events) {
    const arr = eventsByUser.get(evt.actor_user) ?? [];
    arr.push(evt);
    eventsByUser.set(evt.actor_user, arr);
  }
  for (const alt of alerts) {
    const arr = alertsByUser.get(alt.actor_user) ?? [];
    arr.push(alt);
    alertsByUser.set(alt.actor_user, arr);
  }

  const suspectsRaw: SuspectLead[] = [];

  for (const [actorUser, userEvents] of eventsByUser.entries()) {
    const userAlerts = alertsByUser.get(actorUser) ?? [];
    const activeAlerts = userAlerts.filter((a) => a.triage_status !== 'False Positive');
    const confirmedAlerts = userAlerts.filter((a) => a.triage_status === 'Confirmed');

    const meta = getEmployeeMetadata(actorUser);
    const baseline = baselineMap.get(actorUser) ?? {
      actor_user: actorUser,
      role: meta.role,
      department: meta.department,
      branch: meta.branch,
      avg_daily_bytes: meta.avg_bytes,
      observed_bytes: 0,
      avg_off_hours_events: meta.avg_off_hours,
      observed_off_hours_events: 0,
      avg_confidential_reads: meta.avg_reads,
      observed_confidential_reads: 0,
      anomaly_score: 0.05,
    };

    const vectorScores: Record<ThreatVector, number> = {
      'Confidential Information': 0,
      'Suspicious Emails': 0,
      'Unauthorised Access': 0,
      'Internal Activities': 0,
    };

    const vectorsTriggeredSet = new Set<ThreatVector>();
    for (const alt of activeAlerts) {
      vectorsTriggeredSet.add(alt.vector);
      const sevMultiplier = alt.severity === 'Critical' ? 36 : alt.severity === 'High' ? 24 : 14;
      const confirmBoost = alt.triage_status === 'Confirmed' ? 1.15 : 1;
      vectorScores[alt.vector] = Math.min(
        100,
        Math.round(vectorScores[alt.vector] + alt.confidence * sevMultiplier * confirmBoost)
      );
    }

    const avgVectorScore =
      ALL_VECTORS.reduce((acc, v) => acc + vectorScores[v], 0) / ALL_VECTORS.length;
    const multiVectorBonus = vectorsTriggeredSet.size * 11;
    const mlScore = baseline.anomaly_score;
    const nlpScore = mlResult.emailNlpScoresByUser.get(actorUser) ?? 0;

    const compositeRisk = Math.min(
      99,
      Math.round(avgVectorScore * 0.65 + multiVectorBonus + mlScore * 22 + nlpScore * 15)
    );

    const exfilBytes = userEvents
      .filter(
        (e) =>
          (e.source_type === 'network' || e.source_type === 'file_activity') &&
          (/pricing|roster|account|margin|zip|bundle|backup|mega|competitor/i.test(e.target_resource) ||
            e.action.toUpperCase().includes('EXPORT') ||
            e.action.toUpperCase().includes('UPLOAD'))
      )
      .reduce((acc, e) => acc + (e.payload.bytes ?? 0), 0);

    const primaryIps = Array.from(new Set(userEvents.map((e) => e.actor_ip)));
    const devices = Array.from(
      new Set(userEvents.map((e) => e.payload.device_id).filter((d): d is string => Boolean(d)))
    );
    const targetedAssets = Array.from(
      new Set(
        userEvents
          .filter((e) => /pricing|roster|account|margin|zip|executive|vault|sales|contract/i.test(e.target_resource))
          .map((e) => e.target_resource)
      )
    );
    const externalContacts = Array.from(
      new Set(
        userEvents
          .filter(
            (e) =>
              (e.source_type === 'email' || e.source_type === 'network') &&
              (e.target_resource.includes('@') || /mega|proton|staples|dropbox|transfer|rival/i.test(e.target_resource))
          )
          .map((e) => e.payload.recipient || e.target_resource)
      )
    );

    const linkedEventIds = Array.from(new Set(activeAlerts.flatMap((a) => a.linked_event_ids)));
    const criticalCount = activeAlerts.filter((a) => a.severity === 'Critical').length;

    const sortedUserEvents = [...userEvents].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const killChainSummary =
      activeAlerts.length === 0
        ? `Routine ${meta.department.toLowerCase()} activity within normal historical baseline.`
        : `Triggered ${activeAlerts.length} active alerts across ${vectorsTriggeredSet.size} threat vector(s) (${Array.from(
            vectorsTriggeredSet
          ).join(', ')}). First indicator at ${sortedUserEvents[0]?.timestamp.slice(11, 19) ?? '--'} UTC${
            targetedAssets.length > 0 ? ` targeting ${targetedAssets.slice(0, 2).join(', ')}` : ''
          }${externalContacts.length > 0 ? ` with external contact ${externalContacts[0]}` : ''}.`;

    const defaultDisposition: SuspectDisposition =
      compositeRisk >= 75 ? 'Active Lead' : activeAlerts.length > 0 ? 'Monitoring' : 'Cleared';

    const accessPhaseEvents = userEvents.filter(
      (e) =>
        e.source_type === 'auth' &&
        (!e.actor_ip.startsWith('10.') ||
          e.action.toUpperCase().includes('PRIVILEGE') ||
          e.payload.status?.toUpperCase() === 'FAILED' ||
          activeAlerts.some((a) => a.vector === 'Unauthorised Access' && a.linked_event_ids.includes(e.event_id)))
    );
    const stagingPhaseEvents = userEvents.filter(
      (e) =>
        e.source_type === 'file_activity' &&
        (e.action.toUpperCase().includes('EXPORT') ||
          e.action.toUpperCase().includes('ARCHIVE') ||
          e.action.toUpperCase().includes('USB') ||
          /zip|tar\.gz|pricing|roster|account|margin/i.test(e.target_resource))
    );
    const exfilPhaseEvents = userEvents.filter(
      (e) =>
        (e.source_type === 'network' &&
          (e.action.toUpperCase().includes('UPLOAD') || /mega|competitor|dropbox|transfer/i.test(e.target_resource))) ||
        (e.source_type === 'email' &&
          Boolean(e.payload.recipient && !e.payload.recipient.endsWith('@dundermifflin.local')))
    );
    const evasionPhaseEvents = userEvents.filter(
      (e) =>
        e.action.toUpperCase().includes('CLEAR_LOG') ||
        e.action.toUpperCase().includes('DELETE_AUDIT') ||
        /delete after|keep this quiet|off the record/i.test(e.payload.summary)
    );

    const killChainPhases: KillChainPhaseStatus[] = [
      {
        phase: 'Initial Access',
        detected: accessPhaseEvents.length > 0,
        event_ids: accessPhaseEvents.map((e) => e.event_id),
        detail:
          accessPhaseEvents.length > 0
            ? `${accessPhaseEvents.length} anomalous auth/privilege event(s)`
            : 'Standard corporate sign-ins only',
      },
      {
        phase: 'Staging & Collection',
        detected: stagingPhaseEvents.length > 0,
        event_ids: stagingPhaseEvents.map((e) => e.event_id),
        detail:
          stagingPhaseEvents.length > 0
            ? `${stagingPhaseEvents.length} bulk export or archive event(s)`
            : 'No bulk exports or staging archives',
      },
      {
        phase: 'External Exfiltration',
        detected: exfilPhaseEvents.length > 0,
        event_ids: exfilPhaseEvents.map((e) => e.event_id),
        detail:
          exfilPhaseEvents.length > 0
            ? `${exfilPhaseEvents.length} external cloud/email transfer(s)`
            : 'No outbound external transfers',
      },
      {
        phase: 'Audit Evasion',
        detected: evasionPhaseEvents.length > 0,
        event_ids: evasionPhaseEvents.map((e) => e.event_id),
        detail:
          evasionPhaseEvents.length > 0
            ? `${evasionPhaseEvents.length} log-clearing or covert concealment signal(s)`
            : 'No evasion or log tampering observed',
      },
    ];

    suspectsRaw.push({
      rank: 0,
      actor_user: actorUser,
      display_name: meta.display_name,
      role: meta.role,
      department: meta.department,
      branch: meta.branch,
      disposition: suspectDispositionMap.get(actorUser) ?? defaultDisposition,
      investigator_note: suspectNotesMap?.get(actorUser),
      composite_risk_score: activeAlerts.length === 0 ? Math.min(12, compositeRisk) : compositeRisk,
      ml_behavioral_score: mlScore,
      nlp_email_score: nlpScore,
      total_exfil_mb: Number((exfilBytes / 1_000_000).toFixed(1)),
      alert_count: activeAlerts.length,
      confirmed_alert_count: confirmedAlerts.length,
      critical_alert_count: criticalCount,
      vectors_triggered: Array.from(vectorsTriggeredSet),
      vector_scores: vectorScores,
      kill_chain_phases: killChainPhases,
      primary_ips: primaryIps,
      devices,
      targeted_assets: targetedAssets,
      external_contacts: externalContacts,
      linked_event_ids: linkedEventIds,
      kill_chain_summary: killChainSummary,
      baseline,
    });
  }

  suspectsRaw.sort((a, b) => b.composite_risk_score - a.composite_risk_score);
  const suspects = suspectsRaw.map((s, idx) => ({ ...s, rank: idx + 1 }));

  // Build entity relationship graph
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();
  const graphCandidates = suspects.filter((s) => s.alert_count > 0 || s.rank <= 4);

  for (const suspect of graphCandidates) {
    const userNodeId = `user:${suspect.actor_user}`;
    nodeMap.set(userNodeId, {
      id: userNodeId,
      label: suspect.display_name,
      kind: 'suspect',
      risk: suspect.composite_risk_score,
      subtitle: `${suspect.disposition} · Risk ${suspect.composite_risk_score}`,
    });

    const userEvents = eventsByUser.get(suspect.actor_user) ?? [];
    for (const evt of userEvents) {
      const isSuspicious =
        suspect.linked_event_ids.includes(evt.event_id) ||
        suspect.targeted_assets.includes(evt.target_resource) ||
        suspect.external_contacts.includes(evt.payload.recipient || evt.target_resource);

      if (!isSuspicious) continue;

      const ipNodeId = `ip:${evt.actor_ip}`;
      if (!nodeMap.has(ipNodeId)) {
        nodeMap.set(ipNodeId, {
          id: ipNodeId,
          label: evt.actor_ip,
          kind: 'ip',
          risk: evt.actor_ip.startsWith('10.') ? 35 : 85,
          subtitle: evt.actor_ip.startsWith('10.') ? 'Corporate Subnet' : 'External / Remote IP',
        });
      }

      const uIpEdgeId = `${userNodeId}->${ipNodeId}`;
      const existingUIp = edgeMap.get(uIpEdgeId);
      if (existingUIp) {
        existingUIp.weight += 1;
        existingUIp.event_ids.push(evt.event_id);
      } else {
        edgeMap.set(uIpEdgeId, {
          id: uIpEdgeId,
          source: userNodeId,
          target: ipNodeId,
          relation: 'authenticated via',
          weight: 1,
          event_ids: [evt.event_id],
        });
      }

      const targetLabel = evt.payload.recipient || evt.target_resource;
      const isExternal =
        targetLabel.includes('@') || /mega|proton|staples|dropbox|transfer|rival/i.test(targetLabel);
      const targetKind: GraphNode['kind'] = isExternal ? 'external' : 'asset';
      const targetNodeId = `${targetKind}:${targetLabel}`;

      if (!nodeMap.has(targetNodeId)) {
        nodeMap.set(targetNodeId, {
          id: targetNodeId,
          label: targetLabel,
          kind: targetKind,
          risk: isExternal ? 92 : 78,
          subtitle: isExternal ? 'External Destination' : 'Confidential Sales Asset',
        });
      }

      const ipTargetEdgeId = `${ipNodeId}->${targetNodeId}`;
      const existingIpTarget = edgeMap.get(ipTargetEdgeId);
      if (existingIpTarget) {
        existingIpTarget.weight += 1;
        existingIpTarget.event_ids.push(evt.event_id);
      } else {
        edgeMap.set(ipTargetEdgeId, {
          id: ipTargetEdgeId,
          source: ipNodeId,
          target: targetNodeId,
          relation: evt.action.toLowerCase().replace(/_/g, ' '),
          weight: 1,
          event_ids: [evt.event_id],
        });
      }
    }
  }

  // Compute SDG 9, 12, 16 KPIs reflecting live policy mode & triage actions
  const totalEvents = Math.max(events.length, 1);
  const modeLatencyPenalty =
    policy.two_stage_mode === 'deep_full_scan' ? 2.4 : policy.two_stage_mode === 'balanced_two_stage' ? 1.0 : 0.65;
  const effectivePipelineMs = Math.max(4, Math.round(pipelineDurationMs * modeLatencyPenalty));
  const latencyPer1k = Math.round((effectivePipelineMs / totalEvents) * 1000);

  const falsePositivesSuppressed = alerts.filter((a) => a.triage_status === 'False Positive').length;
  const correlatedIncidents = suspects.filter((s) => s.alert_count > 0).length;
  const noiseReductionPct = Number(
    Math.max(0, ((totalEvents - correlatedIncidents) / totalEvents) * 100).toFixed(1)
  );
  const stage1FilteredCount = Math.max(0, events.length - mlResult.eventsScoredByStage2);
  const stage1FilteredPct =
    policy.two_stage_mode === 'deep_full_scan'
      ? 0
      : Number(((stage1FilteredCount / totalEvents) * 100).toFixed(1));

  const flaggedTimestamps = alerts
    .filter((a) => a.triage_status !== 'False Positive')
    .map((a) => new Date(a.timestamp).getTime())
    .filter((t) => !Number.isNaN(t))
    .sort((a, b) => a - b);

  const mttdMinutes =
    flaggedTimestamps.length >= 2
      ? Number(((flaggedTimestamps[flaggedTimestamps.length - 1] - flaggedTimestamps[0]) / 60000).toFixed(1))
      : 4.2;

  const explainableCount = alerts.filter(
    (a) => a.reason.length > 0 && a.linked_event_ids.length > 0
  ).length;
  const triagedCount = alerts.filter((a) => a.triage_status !== 'Open').length;

  const enabledVectorCount = [
    policy.enable_vector_confidential,
    policy.enable_vector_email,
    policy.enable_vector_access,
    policy.enable_vector_internal,
  ].filter(Boolean).length;

  const resilienceScore = Math.round(
    (enabledVectorCount / 4) * 55 +
      (verifiedArtifactsCount === artifactsCount ? 25 : 10) +
      (policy.two_stage_mode !== 'deep_full_scan' ? 20 : 12)
  );

  const sdgMetrics: SdgMetrics = {
    sdg9: {
      ingestion_to_alert_latency_ms: effectivePipelineMs,
      latency_per_1k_events_ms: latencyPer1k,
      active_rules_count: ruleResult.rulesCount,
      active_ml_models_count: mlResult.modelsCount,
      mttd_minutes: mttdMinutes,
      pipeline_resilience_score: resilienceScore,
    },
    sdg16: {
      verified_artifacts_pct:
        artifactsCount === 0 ? 100 : Number(((verifiedArtifactsCount / artifactsCount) * 100).toFixed(1)),
      verified_artifacts_count: verifiedArtifactsCount,
      total_artifacts_count: artifactsCount,
      explainable_alerts_pct:
        alerts.length === 0 ? 100 : Number(((explainableCount / alerts.length) * 100).toFixed(1)),
      triaged_alerts_pct:
        alerts.length === 0 ? 0 : Number(((triagedCount / alerts.length) * 100).toFixed(1)),
      audit_entries_count: auditEntriesCount,
    },
    sdg12: {
      raw_events_count: events.length,
      correlated_incidents_count: correlatedIncidents,
      false_positives_suppressed: falsePositivesSuppressed,
      noise_reduction_ratio_pct: noiseReductionPct,
      stage1_filtered_pct: stage1FilteredPct,
      estimated_compute_saved_pct: mlResult.estimatedComputeSavedPct,
      storage_footprint_reduction_pct: 41.8,
    },
  };

  return {
    alerts,
    suspects,
    graph: {
      nodes: Array.from(nodeMap.values()),
      edges: Array.from(edgeMap.values()),
    },
    sdgMetrics,
  };
}
