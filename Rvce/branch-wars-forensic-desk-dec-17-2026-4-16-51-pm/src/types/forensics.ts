export type SourceType = 'email' | 'auth' | 'network' | 'file_activity';

export type ThreatVector =
  | 'Confidential Information'
  | 'Suspicious Emails'
  | 'Unauthorised Access'
  | 'Internal Activities';

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type AlertTriageStatus = 'Open' | 'Investigating' | 'Confirmed' | 'False Positive';

export type SuspectDisposition = 'Active Lead' | 'Escalated to Legal' | 'Monitoring' | 'Cleared';

export type TwoStageMode = 'strict_rule_gate' | 'balanced_two_stage' | 'deep_full_scan';

export interface DetectionPolicyConfig {
  two_stage_mode: TwoStageMode;
  confidential_mb_threshold: number;
  nlp_email_threshold: number;
  ml_anomaly_threshold: number;
  off_hours_start_utc: number;
  off_hours_end_utc: number;
  enable_vector_confidential: boolean;
  enable_vector_email: boolean;
  enable_vector_access: boolean;
  enable_vector_internal: boolean;
}

export interface ForensicEvent {
  event_id: string;
  artifact_id: string;
  timestamp: string;
  actor_user: string;
  actor_ip: string;
  source_type: SourceType;
  target_resource: string;
  action: string;
  payload: {
    summary: string;
    bytes?: number;
    department?: string;
    device_id?: string;
    subject?: string;
    recipient?: string;
    sender?: string;
    status?: string;
    location?: string;
    attachment?: string;
    raw_snippet?: string;
  };
  risk_flags: string[];
}

export interface EvidenceArtifact {
  artifact_id: string;
  filename: string;
  source_type: SourceType | 'mixed';
  size_bytes: number;
  raw_line_count: number;
  normalized_event_count: number;
  sha256: string;
  verified: boolean;
  ingested_at: string;
  read_only_path: string;
  raw_content_preview: string;
}

export interface ForensicAlert {
  alert_id: string;
  rule_or_model: string;
  stage: 'Stage 1: Rule Engine' | 'Stage 2: ML/NLP Scorer';
  vector: ThreatVector;
  severity: SeverityLevel;
  confidence: number; // 0.0 - 1.0
  reason: string;
  feature_attributions: Array<{
    signal: string;
    contribution: number;
  }>;
  matched_phrases?: string[];
  linked_event_ids: string[];
  actor_user: string;
  actor_ip: string;
  timestamp: string;
  triage_status: AlertTriageStatus;
  triage_note?: string;
}

export interface UserBaselineProfile {
  actor_user: string;
  role: string;
  department: string;
  branch: string;
  avg_daily_bytes: number;
  observed_bytes: number;
  avg_off_hours_events: number;
  observed_off_hours_events: number;
  avg_confidential_reads: number;
  observed_confidential_reads: number;
  anomaly_score: number; // 0.0 - 1.0
}

export interface KillChainPhaseStatus {
  phase: 'Initial Access' | 'Staging & Collection' | 'External Exfiltration' | 'Audit Evasion';
  detected: boolean;
  event_ids: string[];
  detail: string;
}

export interface SuspectLead {
  rank: number;
  actor_user: string;
  display_name: string;
  role: string;
  department: string;
  branch: string;
  disposition: SuspectDisposition;
  investigator_note?: string;
  composite_risk_score: number; // 0 - 100
  ml_behavioral_score: number; // 0.0 - 1.0
  nlp_email_score: number; // 0.0 - 1.0
  total_exfil_mb: number;
  alert_count: number;
  confirmed_alert_count: number;
  critical_alert_count: number;
  vectors_triggered: ThreatVector[];
  vector_scores: Record<ThreatVector, number>;
  kill_chain_phases: KillChainPhaseStatus[];
  primary_ips: string[];
  devices: string[];
  targeted_assets: string[];
  external_contacts: string[];
  linked_event_ids: string[];
  kill_chain_summary: string;
  baseline: UserBaselineProfile;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: 'suspect' | 'ip' | 'asset' | 'external';
  risk: number;
  subtitle: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  weight: number;
  event_ids: string[];
}

export interface AuditLogEntry {
  audit_id: string;
  timestamp: string;
  action:
    | 'INGEST_ARTIFACT'
    | 'VERIFY_HASH'
    | 'TAMPER_DETECTED'
    | 'RESTORE_ARTIFACT'
    | 'RUN_DETECTION'
    | 'UPDATE_POLICY'
    | 'TRIAGE_ALERT'
    | 'UPDATE_DISPOSITION'
    | 'ADD_NOTE'
    | 'SWITCH_CASE'
    | 'EXPORT_REPORT'
    | 'LOAD_SAMPLE'
    | 'RESET_CASE';
  actor: string;
  detail: string;
  sha256_ref?: string;
}

export interface SdgMetrics {
  sdg9: {
    ingestion_to_alert_latency_ms: number;
    latency_per_1k_events_ms: number;
    active_rules_count: number;
    active_ml_models_count: number;
    mttd_minutes: number;
    pipeline_resilience_score: number;
  };
  sdg16: {
    verified_artifacts_pct: number;
    verified_artifacts_count: number;
    total_artifacts_count: number;
    explainable_alerts_pct: number;
    triaged_alerts_pct: number;
    audit_entries_count: number;
  };
  sdg12: {
    raw_events_count: number;
    correlated_incidents_count: number;
    false_positives_suppressed: number;
    noise_reduction_ratio_pct: number;
    stage1_filtered_pct: number;
    estimated_compute_saved_pct: number;
    storage_footprint_reduction_pct: number;
  };
}

export interface CaseSummaryOption {
  case_id: string;
  case_title: string;
  description: string;
}

export interface CaseWorkspaceSnapshot {
  case_id: string;
  case_title: string;
  available_cases: CaseSummaryOption[];
  last_analyzed_at: string;
  policy: DetectionPolicyConfig;
  artifacts: EvidenceArtifact[];
  events: ForensicEvent[];
  alerts: ForensicAlert[];
  suspects: SuspectLead[];
  graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  sdg_metrics: SdgMetrics;
  audit_log: AuditLogEntry[];
}
