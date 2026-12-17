import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';
import type { CaseWorkspaceSnapshot, DetectionPolicyConfig, TwoStageMode } from '../types/forensics';

interface ReportsSdgViewProps {
  data: CaseWorkspaceSnapshot;
  onUpdatePolicy: (patch: Partial<DetectionPolicyConfig>) => Promise<void>;
  onExportReport: (format: 'markdown' | 'json') => void;
}

export function ReportsSdgView({ data, onUpdatePolicy, onExportReport }: ReportsSdgViewProps) {
  const [markdownPreview, setMarkdownPreview] = useState<string>('');
  const [loadingPreview, setLoadingPreview] = useState(false);

  useEffect(() => {
    let active = true;
    setLoadingPreview(true);
    fetch('/api/reports/preview')
      .then((res) => res.json())
      .then((body: { markdown?: string }) => {
        if (active && body.markdown) {
          setMarkdownPreview(body.markdown);
        }
      })
      .catch(() => {
        if (active) setMarkdownPreview('Failed to load report preview.');
      })
      .finally(() => {
        if (active) setLoadingPreview(false);
      });
    return () => {
      active = false;
    };
  }, [data.last_analyzed_at, data.audit_log.length]);

  const { sdg9, sdg12, sdg16 } = data.sdg_metrics;

  return (
    <div className="space-y-6">
      {/* Live SDG Operational Control Panel */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              SDG 9, 12 & 16 Operational Policy Controls
            </h2>
            <p className="text-xs text-[#64748B]">
              Test how two-stage gating and vector coverage affect compute efficiency, latency, and institutional audit metrics
            </p>
          </div>
          <div className="flex items-center gap-1 p-1 bg-[#F1F5F9] rounded-md">
            {(
              [
                { id: 'strict_rule_gate', label: 'Strict Gate' },
                { id: 'balanced_two_stage', label: 'Balanced Two-Stage' },
                { id: 'deep_full_scan', label: 'Deep Full Scan' },
              ] as Array<{ id: TwoStageMode; label: string }>
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => void onUpdatePolicy({ two_stage_mode: mode.id })}
                className={`px-2.5 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
                  data.policy.two_stage_mode === mode.id
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#64748B] hover:text-[#0F172A]'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* SDG 9, 12, 16 Measurable Implementation Metrics */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-3">
          <div>
            <div className="text-xs font-medium text-[#1D4ED8]">SDG 9 · Infrastructure & Innovation</div>
            <h3 className="mt-1 font-display text-base font-semibold text-[#0F172A]">
              Resilient Low-Latency Detection
            </h3>
          </div>
          <div className="space-y-2 pt-2 border-t border-[#E2E8F0] text-xs">
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Pipeline Resilience Score</span>
              <span className="font-mono font-semibold tabular-nums text-[#1D4ED8]">
                {sdg9.pipeline_resilience_score}/100
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Ingestion-to-Alert Latency</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg9.latency_per_1k_events_ms} ms / 1k events
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Active Rules + ML/NLP Models</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg9.active_rules_count} rules · {sdg9.active_ml_models_count} models
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Mean Time to Detect (MTTD)</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg9.mttd_minutes} min
              </span>
            </div>
          </div>
        </section>

        <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-3">
          <div>
            <div className="text-xs font-medium text-[#15803D]">SDG 16 · Peace, Justice & Institutions</div>
            <h3 className="mt-1 font-display text-base font-semibold text-[#0F172A]">
              Tamper-Evident & Explainable AI
            </h3>
          </div>
          <div className="space-y-2 pt-2 border-t border-[#E2E8F0] text-xs">
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">SHA-256 Verified Artifacts</span>
              <span className="font-mono font-semibold tabular-nums text-[#15803D]">
                {sdg16.verified_artifacts_pct}% ({sdg16.verified_artifacts_count}/{sdg16.total_artifacts_count})
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Explainable Alerts w/ Evidence</span>
              <span className="font-mono font-semibold tabular-nums text-[#15803D]">
                {sdg16.explainable_alerts_pct}%
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Investigator Triage Completeness</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg16.triaged_alerts_pct}%
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Audit Trail Completeness</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg16.audit_entries_count} logged actions
              </span>
            </div>
          </div>
        </section>

        <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-3">
          <div>
            <div className="text-xs font-medium text-[#D97706]">SDG 12 · Responsible Operations</div>
            <h3 className="mt-1 font-display text-base font-semibold text-[#0F172A]">
              Two-Stage Compute & Noise Reduction
            </h3>
          </div>
          <div className="space-y-2 pt-2 border-t border-[#E2E8F0] text-xs">
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Alert Noise Reduction Ratio</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg12.noise_reduction_ratio_pct}%
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Filtered by Stage 1 Prior to ML</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg12.stage1_filtered_pct}%
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">Estimated ML Compute Saved</span>
              <span className="font-mono font-semibold tabular-nums text-[#15803D]">
                {sdg12.estimated_compute_saved_pct}%
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#475569]">False Positives Suppressed</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {sdg12.false_positives_suppressed} alerts
              </span>
            </div>
          </div>
        </section>
      </div>

      {/* Report Export & Preview */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#E2E8F0]">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Case Dossier Export (Markdown & JSON)
            </h2>
            <p className="text-xs text-[#64748B]">
              Includes executive lead conclusion, SHA-256 Chain of Custody manifest, explainable alerts, and SDG metrics
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onExportReport('markdown')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#FFFFFF] bg-[#0F172A] rounded-md hover:bg-[#1E293B] whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Export Markdown
            </button>
            <button
              type="button"
              onClick={() => onExportReport('json')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#0F172A] border border-[#CBD5E1] bg-[#FFFFFF] rounded-md hover:bg-[#F8FAFC] whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
          </div>
        </div>

        <div className="p-5">
          {loadingPreview ? (
            <div className="h-64 animate-pulse rounded-md bg-[#F1F5F9]" />
          ) : (
            <pre className="max-h-96 overflow-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4 font-mono text-xs leading-relaxed text-[#0F172A] whitespace-pre-wrap">
              {markdownPreview}
            </pre>
          )}
        </div>
      </section>

      {/* Forensic Audit Trail */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E2E8F0]">
          <h2 className="font-display text-base font-semibold text-[#0F172A]">
            Chain of Custody & Investigator Audit Trail
          </h2>
          <p className="text-xs text-[#64748B]">
            Immutable record of artifact intake, hash verification, policy changes, alert triage, and report exports
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                <th className="py-2.5 px-4">Audit ID</th>
                <th className="py-2.5 px-4">Timestamp</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {data.audit_log.map((entry) => (
                <tr key={entry.audit_id} className="hover:bg-[#F8FAFC]">
                  <td className="py-2.5 px-4 font-mono text-[#475569] whitespace-nowrap">
                    {entry.audit_id}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-[#64748B] whitespace-nowrap">
                    {entry.timestamp.replace('T', ' ').slice(0, 19)} UTC
                  </td>
                  <td className="py-2.5 px-4 font-mono font-medium text-[#0F172A] whitespace-nowrap">
                    {entry.action}
                  </td>
                  <td className="py-2.5 px-4 text-[#475569] whitespace-nowrap">{entry.actor}</td>
                  <td className="py-2.5 px-4 text-[#334155]">
                    <div>{entry.detail}</div>
                    {entry.sha256_ref && (
                      <div className="font-mono text-[11px] text-[#64748B]">
                        SHA-256: {entry.sha256_ref.slice(0, 24)}…
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
