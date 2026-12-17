import fs from 'node:fs';
import path from 'node:path';
import type {
  AlertTriageStatus,
  AuditLogEntry,
  CaseWorkspaceSnapshot,
  DetectionPolicyConfig,
  EvidenceArtifact,
  ForensicEvent,
  SourceType,
  SuspectDisposition,
} from '../../types/forensics.ts';
import { correlateCase } from '../correlator/correlator.ts';
import { SAMPLE_CASES } from '../data/sampleCase.ts';
import { runMlAndNlpScorers } from '../detectors/mlScorer.ts';
import { runRuleBasedDetectors } from '../detectors/rules.ts';
import {
  ingestAndNormalizeArtifact,
  restoreArtifactOnDisk,
  simulateArtifactTamperOnDisk,
  verifyArtifactFileHash,
} from '../ingest/parser.ts';

const MANIFEST_PATH = path.resolve(process.cwd(), '.forensic-store', 'hashes.json');

const DEFAULT_POLICY: DetectionPolicyConfig = {
  two_stage_mode: 'balanced_two_stage',
  confidential_mb_threshold: 5,
  nlp_email_threshold: 0.52,
  ml_anomaly_threshold: 0.55,
  off_hours_start_utc: 22,
  off_hours_end_utc: 6,
  enable_vector_confidential: true,
  enable_vector_email: true,
  enable_vector_access: true,
  enable_vector_internal: true,
};

class ForensicCaseStore {
  private artifacts: EvidenceArtifact[] = [];
  private events: ForensicEvent[] = [];
  private auditLog: AuditLogEntry[] = [];
  private policy: DetectionPolicyConfig = { ...DEFAULT_POLICY };
  private alertTriageMap = new Map<string, { status: AlertTriageStatus; note?: string }>();
  private suspectDispositionMap = new Map<string, SuspectDisposition>();
  private suspectNotesMap = new Map<string, string>();
  private artifactOriginalContents = new Map<string, string>();
  private snapshot: CaseWorkspaceSnapshot | null = null;
  private caseId = SAMPLE_CASES[0].case_id;
  private caseTitle = SAMPLE_CASES[0].case_title;

  constructor() {
    this.loadSampleCase(SAMPLE_CASES[0].case_id);
  }

  private appendAudit(
    action: AuditLogEntry['action'],
    detail: string,
    actor = 'Lead Investigator',
    sha256_ref?: string
  ): void {
    this.auditLog.unshift({
      audit_id: `AUD-${String(this.auditLog.length + 1).padStart(4, '0')}`,
      timestamp: new Date().toISOString(),
      action,
      actor,
      detail,
      sha256_ref,
    });
  }

  private persistManifest(): void {
    try {
      fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
      const manifest = {
        case_id: this.caseId,
        case_title: this.caseTitle,
        updated_at: new Date().toISOString(),
        artifacts: this.artifacts.map((a) => ({
          artifact_id: a.artifact_id,
          filename: a.filename,
          sha256: a.sha256,
          verified: a.verified,
          read_only_path: a.read_only_path,
          ingested_at: a.ingested_at,
        })),
      };
      fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2), 'utf8');
    } catch {
      // ignore disk write issues in ephemeral containers
    }
  }

  private recomputeAnalysis(): CaseWorkspaceSnapshot {
    const start = performance.now();
    const ruleResult = runRuleBasedDetectors(this.events, this.policy);
    const mlResult = runMlAndNlpScorers(this.events, ruleResult.stage1FlaggedEventIds, this.policy);
    const elapsedMs = Math.max(4, Math.round(performance.now() - start));

    const verifiedCount = this.artifacts.filter((a) => a.verified).length;
    const correlated = correlateCase({
      events: this.events,
      ruleResult,
      mlResult,
      policy: this.policy,
      alertTriageMap: this.alertTriageMap,
      suspectDispositionMap: this.suspectDispositionMap,
      suspectNotesMap: this.suspectNotesMap,
      artifactsCount: this.artifacts.length,
      verifiedArtifactsCount: verifiedCount,
      auditEntriesCount: this.auditLog.length,
      pipelineDurationMs: elapsedMs,
    });

    this.persistManifest();

    this.snapshot = {
      case_id: this.caseId,
      case_title: this.caseTitle,
      available_cases: SAMPLE_CASES.map((c) => ({
        case_id: c.case_id,
        case_title: c.case_title,
        description: c.description,
      })),
      last_analyzed_at: new Date().toISOString(),
      policy: { ...this.policy },
      artifacts: this.artifacts,
      events: [...this.events].sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
      alerts: correlated.alerts,
      suspects: correlated.suspects,
      graph: correlated.graph,
      sdg_metrics: correlated.sdgMetrics,
      audit_log: this.auditLog,
    };
    return this.snapshot;
  }

  public getSnapshot(): CaseWorkspaceSnapshot {
    if (!this.snapshot) {
      return this.recomputeAnalysis();
    }
    return this.snapshot;
  }

  public loadSampleCase(requestedCaseId?: string): CaseWorkspaceSnapshot {
    const targetCase =
      SAMPLE_CASES.find((c) => c.case_id === requestedCaseId) ?? SAMPLE_CASES[0];
    this.caseId = targetCase.case_id;
    this.caseTitle = targetCase.case_title;
    this.artifacts = [];
    this.events = [];
    this.auditLog = [];
    this.alertTriageMap.clear();
    this.suspectDispositionMap.clear();
    this.suspectNotesMap.clear();
    this.artifactOriginalContents.clear();

    for (const spec of targetCase.artifacts) {
      const { artifact, events } = ingestAndNormalizeArtifact({
        filename: spec.filename,
        content: spec.content,
        sourceHint: spec.sourceHint,
      });
      this.artifacts.push(artifact);
      this.artifactOriginalContents.set(artifact.artifact_id, spec.content);
      this.events.push(...events);
      this.appendAudit(
        'INGEST_ARTIFACT',
        `Ingested ${artifact.filename} (${artifact.normalized_event_count} events) with SHA-256 verification`,
        'Evidence Intake Service',
        artifact.sha256
      );
    }

    this.appendAudit(
      'LOAD_SAMPLE',
      `Loaded ${targetCase.case_id} forensic dataset (${this.events.length} normalized events)`,
      'Lead Investigator'
    );
    this.appendAudit(
      'RUN_DETECTION',
      `Executed policy "${this.policy.two_stage_mode}" across Stage 1 Rules and Stage 2 ML/NLP Scorers`,
      'Detection Engine'
    );
    return this.recomputeAnalysis();
  }

  public resetCase(): CaseWorkspaceSnapshot {
    this.artifacts = [];
    this.events = [];
    this.auditLog = [];
    this.alertTriageMap.clear();
    this.suspectDispositionMap.clear();
    this.suspectNotesMap.clear();
    this.artifactOriginalContents.clear();
    this.appendAudit('RESET_CASE', 'Cleared active case workspace for fresh artifact ingestion', 'Lead Investigator');
    return this.recomputeAnalysis();
  }

  public updatePolicy(patch: Partial<DetectionPolicyConfig>): CaseWorkspaceSnapshot {
    this.policy = {
      ...this.policy,
      ...patch,
    };
    this.appendAudit(
      'UPDATE_POLICY',
      `Updated detection policy (${this.policy.two_stage_mode}, DLP ${this.policy.confidential_mb_threshold} MB, NLP ${this.policy.nlp_email_threshold.toFixed(
        2
      )}, ML ${this.policy.ml_anomaly_threshold.toFixed(2)})`,
      'SOC Policy Lead'
    );
    return this.recomputeAnalysis();
  }

  public triageAlert(alertId: string, status: AlertTriageStatus, note?: string): CaseWorkspaceSnapshot {
    this.alertTriageMap.set(alertId, { status, note });
    this.appendAudit(
      'TRIAGE_ALERT',
      `Triaged alert ${alertId} as "${status}"${note ? ` (${note})` : ''}`,
      'Lead Investigator'
    );
    return this.recomputeAnalysis();
  }

  public updateSuspectDisposition(actorUser: string, disposition: SuspectDisposition): CaseWorkspaceSnapshot {
    this.suspectDispositionMap.set(actorUser, disposition);
    this.appendAudit(
      'UPDATE_DISPOSITION',
      `Updated suspect ${actorUser} disposition to "${disposition}"`,
      'Lead Investigator'
    );
    return this.recomputeAnalysis();
  }

  public updateSuspectNote(actorUser: string, note: string): CaseWorkspaceSnapshot {
    const trimmed = note.trim();
    if (trimmed) {
      this.suspectNotesMap.set(actorUser, trimmed);
    } else {
      this.suspectNotesMap.delete(actorUser);
    }
    this.appendAudit(
      'ADD_NOTE',
      `Updated investigator dossier note for ${actorUser}`,
      'Lead Investigator'
    );
    return this.recomputeAnalysis();
  }

  public ingestArtifact(params: {
    filename: string;
    content: string;
    sourceHint?: SourceType | 'mixed';
  }): { snapshot: CaseWorkspaceSnapshot; artifact: EvidenceArtifact } {
    const { artifact, events } = ingestAndNormalizeArtifact(params);

    const duplicate = this.artifacts.find((a) => a.sha256 === artifact.sha256);
    if (duplicate) {
      this.appendAudit(
        'VERIFY_HASH',
        `Artifact ${artifact.filename} matched existing SHA-256 in Chain of Custody`,
        'Evidence Intake Service',
        artifact.sha256
      );
      return { snapshot: this.recomputeAnalysis(), artifact: duplicate };
    }

    this.artifacts.push(artifact);
    this.artifactOriginalContents.set(artifact.artifact_id, params.content);
    this.events.push(...events);
    this.appendAudit(
      'INGEST_ARTIFACT',
      `Ingested ${artifact.filename} (${events.length} normalized events) into read-only store`,
      'Lead Investigator',
      artifact.sha256
    );
    this.appendAudit(
      'RUN_DETECTION',
      `Re-evaluated ${this.events.length} events under policy "${this.policy.two_stage_mode}"`,
      'Detection Engine'
    );
    return { snapshot: this.recomputeAnalysis(), artifact };
  }

  public verifyArtifact(artifactId: string): { verified: boolean; snapshot: CaseWorkspaceSnapshot } {
    const target = this.artifacts.find((a) => a.artifact_id === artifactId);
    if (!target) {
      throw new Error(`Artifact ${artifactId} not found`);
    }
    const ok = verifyArtifactFileHash(target);
    target.verified = ok;
    this.appendAudit(
      ok ? 'VERIFY_HASH' : 'TAMPER_DETECTED',
      `SHA-256 integrity re-check for ${target.filename}: ${ok ? 'VERIFIED' : 'MISMATCH DETECTED'}`,
      'Lead Investigator',
      target.sha256
    );
    return { verified: ok, snapshot: this.recomputeAnalysis() };
  }

  public simulateTamperTest(artifactId: string): { verified: boolean; snapshot: CaseWorkspaceSnapshot } {
    const target = this.artifacts.find((a) => a.artifact_id === artifactId);
    if (!target) {
      throw new Error(`Artifact ${artifactId} not found`);
    }
    simulateArtifactTamperOnDisk(target);
    const ok = verifyArtifactFileHash(target);
    target.verified = ok;
    this.appendAudit(
      'TAMPER_DETECTED',
      `Tamper simulation modified ${target.filename} on disk; SHA-256 seal broken (${ok ? 'VERIFIED' : 'MISMATCH'})`,
      'Integrity Verifier',
      target.sha256
    );
    return { verified: ok, snapshot: this.recomputeAnalysis() };
  }

  public restoreArtifact(artifactId: string): { verified: boolean; snapshot: CaseWorkspaceSnapshot } {
    const target = this.artifacts.find((a) => a.artifact_id === artifactId);
    if (!target) {
      throw new Error(`Artifact ${artifactId} not found`);
    }
    const original = this.artifactOriginalContents.get(artifactId);
    if (!original) {
      throw new Error(`Sealed backup for ${artifactId} unavailable`);
    }
    restoreArtifactOnDisk(target, original);
    const ok = verifyArtifactFileHash(target);
    target.verified = ok;
    this.appendAudit(
      'RESTORE_ARTIFACT',
      `Restored sealed read-only copy of ${target.filename}; SHA-256 ${ok ? 'VERIFIED' : 'MISMATCH'}`,
      'Lead Investigator',
      target.sha256
    );
    return { verified: ok, snapshot: this.recomputeAnalysis() };
  }

  public buildMarkdownReport(): string {
    const snap = this.getSnapshot();
    const topSuspect = snap.suspects[0];
    const lines: string[] = [
      `# Digital Forensic Investigation Report — ${snap.case_title}`,
      ``,
      `- **Case ID:** ${snap.case_id}`,
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Active Policy Mode:** ${snap.policy.two_stage_mode} (DLP >= ${snap.policy.confidential_mb_threshold} MB, NLP >= ${snap.policy.nlp_email_threshold.toFixed(
        2
      )}, ML >= ${snap.policy.ml_anomaly_threshold.toFixed(2)})`,
      `- **Total Artifacts:** ${snap.artifacts.length} (${snap.sdg_metrics.sdg16.verified_artifacts_pct}% SHA-256 verified)`,
      `- **Total Normalized Events:** ${snap.events.length}`,
      `- **Total Alerts Triggered:** ${snap.alerts.length} (${snap.sdg_metrics.sdg16.explainable_alerts_pct}% explainable, ${snap.sdg_metrics.sdg16.triaged_alerts_pct}% triaged)`,
      ``,
      `## 1. Executive Conclusion`,
      topSuspect
        ? `Primary Lead: **${topSuspect.display_name}** (\`${topSuspect.actor_user}\`, ${topSuspect.role}) · Disposition: **${topSuspect.disposition}** · Composite risk score **${topSuspect.composite_risk_score}/100**. ${topSuspect.kill_chain_summary}`
        : `No suspect leads identified in current workspace.`,
      ``,
      `## 2. Chain of Custody Manifest (SHA-256)`,
      `| Artifact ID | Filename | Source | Events | SHA-256 | Verified |`,
      `| :--- | :--- | :--- | ---: | :--- | :--- |`,
      ...snap.artifacts.map(
        (a) =>
          `| ${a.artifact_id} | ${a.filename} | ${a.source_type} | ${a.normalized_event_count} | \`${a.sha256}\` | ${
            a.verified ? 'Verified' : 'Mismatch'
          } |`
      ),
      ``,
      `## 3. Ranked Suspect Leads`,
      ...snap.suspects.slice(0, 6).map(
        (s) =>
          `### #${s.rank} ${s.display_name} (\`${s.actor_user}\`) — Risk ${s.composite_risk_score}/100 · ${s.disposition}\n` +
          `- **Department / Branch:** ${s.department} · ${s.branch}\n` +
          `- **ML Behavioral Score:** ${s.ml_behavioral_score.toFixed(2)} | **NLP Email Score:** ${s.nlp_email_score.toFixed(2)} | **Exfiltration Volume:** ${s.total_exfil_mb} MB\n` +
          `- **Vectors Triggered:** ${s.vectors_triggered.join(', ') || 'None'}\n` +
          `- **Kill-Chain Phases:** ${s.kill_chain_phases
            .filter((p) => p.detected)
            .map((p) => p.phase)
            .join(' -> ') || 'None'}\n` +
          `- **Linked Event IDs:** ${s.linked_event_ids.join(', ') || 'None'}\n` +
          (s.investigator_note ? `- **Investigator Note:** ${s.investigator_note}\n` : '') +
          `- **Summary:** ${s.kill_chain_summary}\n`
      ),
      `## 4. Explainable Alerts`,
      ...snap.alerts.map(
        (alt) =>
          `- **[${alt.severity} · ${alt.triage_status}] ${alt.alert_id} (${alt.rule_or_model})** — ${alt.reason} *(Confidence: ${alt.confidence.toFixed(
            2
          )}, Events: ${alt.linked_event_ids.join(', ')})*`
      ),
      ``,
      `## 5. SDG 9, 12 & 16 Measurable Impact Metrics`,
      `- **SDG 9 (Infrastructure & Innovation):** ${snap.sdg_metrics.sdg9.latency_per_1k_events_ms} ms / 1,000 events · ${snap.sdg_metrics.sdg9.active_rules_count} rules + ${snap.sdg_metrics.sdg9.active_ml_models_count} ML/NLP models · MTTD ${snap.sdg_metrics.sdg9.mttd_minutes} min · Resilience ${snap.sdg_metrics.sdg9.pipeline_resilience_score}/100`,
      `- **SDG 16 (Peace, Justice & Strong Institutions):** ${snap.sdg_metrics.sdg16.verified_artifacts_pct}% SHA-256 verified · ${snap.sdg_metrics.sdg16.explainable_alerts_pct}% explainable alerts · ${snap.sdg_metrics.sdg16.triaged_alerts_pct}% triaged · ${snap.sdg_metrics.sdg16.audit_entries_count} audit log entries`,
      `- **SDG 12 (Responsible Consumption & Production):** ${snap.sdg_metrics.sdg12.noise_reduction_ratio_pct}% alert noise reduction · ${snap.sdg_metrics.sdg12.stage1_filtered_pct}% traffic filtered cheaply prior to Stage 2 ML scoring · ${snap.sdg_metrics.sdg12.estimated_compute_saved_pct}% ML compute saved`,
    ];
    return lines.join('\n');
  }

  public recordExportAudit(format: 'markdown' | 'json'): void {
    this.appendAudit(
      'EXPORT_REPORT',
      `Exported forensic case dossier in ${format.toUpperCase()} format`,
      'Lead Investigator'
    );
    if (this.snapshot) {
      this.snapshot = {
        ...this.snapshot,
        audit_log: this.auditLog,
        sdg_metrics: {
          ...this.snapshot.sdg_metrics,
          sdg16: {
            ...this.snapshot.sdg_metrics.sdg16,
            audit_entries_count: this.auditLog.length,
          },
        },
      };
    }
  }
}

export const caseStore = new ForensicCaseStore();
