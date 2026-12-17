import { ArrowUpRight } from 'lucide-react';
import type { CaseWorkspaceSnapshot, ThreatVector } from '../types/forensics';
import { TimelineChart } from './TimelineChart';

interface OverviewViewProps {
  data: CaseWorkspaceSnapshot;
  onInspectSuspect: (actorUser: string) => void;
  onSwitchCase: (caseId: string) => Promise<void>;
  onNavigate: (tab: 'upload' | 'vectors' | 'suspects' | 'alerts' | 'reports') => void;
}

const VECTORS: ThreatVector[] = [
  'Confidential Information',
  'Suspicious Emails',
  'Unauthorised Access',
  'Internal Activities',
];

export function OverviewView({ data, onInspectSuspect, onSwitchCase, onNavigate }: OverviewViewProps) {
  const topSuspect = data.suspects[0] ?? null;
  const criticalAlerts = data.alerts.filter((a) => a.severity === 'Critical' && a.triage_status !== 'False Positive').length;
  const openAlerts = data.alerts.filter((a) => a.triage_status === 'Open').length;

  const vectorCounts = VECTORS.map((vec) => {
    const matched = data.alerts.filter((a) => a.vector === vec && a.triage_status !== 'False Positive');
    const crit = matched.filter((a) => a.severity === 'Critical').length;
    return {
      vector: vec,
      total: matched.length,
      critical: crit,
    };
  });

  const maxVectorAlerts = Math.max(1, ...vectorCounts.map((v) => v.total));

  return (
    <div className="space-y-6">
      {/* Case & Workflow Posture Banner */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] px-5 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-0.5 min-w-0">
          <div className="text-xs text-[#64748B]">
            Active Investigation Workspace · Policy:{' '}
            <span className="font-mono font-medium text-[#0F172A]">{data.policy.two_stage_mode}</span>
          </div>
          <h1 className="font-display text-lg font-semibold text-[#0F172A] truncate">
            {data.case_title}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Switch active forensic case"
            value={data.case_id}
            onChange={(e) => void onSwitchCase(e.target.value)}
            className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-1.5 text-xs font-medium text-[#0F172A]"
          >
            {data.available_cases.map((c) => (
              <option key={c.case_id} value={c.case_id}>
                {c.case_id} — {c.case_title}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => onNavigate('vectors')}
            className="px-3.5 py-1.5 text-xs font-medium text-[#1D4ED8] border border-[#BFDBFE] bg-[#EFF6FF] rounded-md hover:bg-[#DBEAFE] whitespace-nowrap"
          >
            Tune Pipeline Policy
          </button>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Primary Suspect Lead</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="font-display text-xl font-semibold text-[#0F172A] truncate">
              {topSuspect ? topSuspect.display_name : 'None'}
            </span>
            <span className="font-mono text-sm font-semibold tabular-nums text-[#DC2626]">
              {topSuspect ? `${topSuspect.composite_risk_score}/100` : '--'}
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B] truncate">
            {topSuspect
              ? `${topSuspect.disposition} · ${topSuspect.total_exfil_mb} MB flagged`
              : 'Upload logs to begin correlation'}
          </div>
        </div>

        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Alert Triage Queue</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#0F172A]">
              {openAlerts} Open
            </span>
            <span className="text-xs font-medium text-[#DC2626] tabular-nums">
              {criticalAlerts} Critical
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B] tabular-nums">
            {data.sdg_metrics.sdg16.explainable_alerts_pct}% explainable · {data.sdg_metrics.sdg16.triaged_alerts_pct}% triaged
          </div>
        </div>

        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Chain of Custody (SDG 16)</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#0F172A]">
              {data.sdg_metrics.sdg16.verified_artifacts_count}/{data.sdg_metrics.sdg16.total_artifacts_count}
            </span>
            <span className="text-xs font-medium text-[#15803D] tabular-nums">
              {data.sdg_metrics.sdg16.verified_artifacts_pct}% SHA-256 Verified
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B] tabular-nums">
            {data.events.length} normalized events · {data.sdg_metrics.sdg16.audit_entries_count} audit logs
          </div>
        </div>

        <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
          <div className="text-xs font-medium text-[#64748B]">Compute & Noise Reduction (SDG 12)</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="font-mono text-2xl font-semibold tabular-nums text-[#0F172A]">
              {data.sdg_metrics.sdg12.estimated_compute_saved_pct}%
            </span>
            <span className="text-xs font-medium text-[#1D4ED8] tabular-nums">
              {data.sdg_metrics.sdg9.latency_per_1k_events_ms} ms / 1k
            </span>
          </div>
          <div className="mt-1 text-xs text-[#64748B] tabular-nums">
            {data.sdg_metrics.sdg12.noise_reduction_ratio_pct}% noise reduction · {data.sdg_metrics.sdg12.false_positives_suppressed} FP suppressed
          </div>
        </div>
      </div>

      {/* Main 2-column grid: Timeline + Threat Vector Breakdown */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
        <section className="lg:col-span-8 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 flex flex-col justify-between">
          <div>
            <div className="mb-4 flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-semibold text-[#0F172A]">
                  Chronological Leak & Access Timeline
                </h2>
                <p className="text-xs text-[#64748B]">
                  Hourly distribution of routine traffic vs. rule and ML-flagged forensic indicators
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('alerts')}
                className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap shrink-0"
              >
                Triage Alerts
                <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>
            <TimelineChart events={data.events} alerts={data.alerts} />
          </div>
        </section>

        <section className="lg:col-span-4 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 flex flex-col justify-between">
          <div>
            <div className="mb-4 flex items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-[#0F172A]">
                  Four Threat Vectors
                </h2>
                <p className="text-xs text-[#64748B]">
                  Active policy coverage across corporate risk vectors
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('vectors')}
                className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap shrink-0"
              >
                Deep Dive
              </button>
            </div>

            <div className="space-y-4">
              {vectorCounts.map((item) => {
                const widthPct = Math.round((item.total / maxVectorAlerts) * 100);
                return (
                  <div key={item.vector} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-[#0F172A]">{item.vector}</span>
                      <span className="font-mono tabular-nums text-[#475569]">
                        {item.total} alerts{item.critical > 0 ? ` · ${item.critical} critical` : ''}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-[#F1F5F9]">
                      <div
                        className={`h-full rounded-full ${
                          item.critical > 0 ? 'bg-[#DC2626]' : item.total > 0 ? 'bg-[#1D4ED8]' : 'bg-[#CBD5E1]'
                        }`}
                        style={{ width: `${Math.max(item.total > 0 ? 10 : 0, widthPct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="mt-5 pt-4 border-t border-[#E2E8F0] flex items-center justify-between text-xs text-[#64748B]">
            <span>Pipeline Resilience (SDG 9)</span>
            <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
              {data.sdg_metrics.sdg9.pipeline_resilience_score}/100 · MTTD {data.sdg_metrics.sdg9.mttd_minutes} min
            </span>
          </div>
        </section>
      </div>

      {/* Suspect Lead Ranking Table */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#E2E8F0]">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Ranked Suspect Leads & Dispositions
            </h2>
            <p className="text-xs text-[#64748B]">
              Correlated across authentication, file exports, network proxy flows, and corporate email
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('suspects')}
            className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap shrink-0"
          >
            Open Relationship Graph
            <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-xs font-medium text-[#64748B]">
                <th className="py-2.5 px-4">Rank</th>
                <th className="py-2.5 px-4">Employee</th>
                <th className="py-2.5 px-4">Disposition</th>
                <th className="py-2.5 px-4 text-right">Composite Risk</th>
                <th className="py-2.5 px-4 text-right">Exfil Volume</th>
                <th className="py-2.5 px-4 text-right">ML / NLP</th>
                <th className="py-2.5 px-4">Triggered Vectors</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {data.suspects.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-sm text-[#64748B]">
                    No employee records available. Upload logs or load a sample case.
                  </td>
                </tr>
              ) : (
                data.suspects.map((suspect) => {
                  const riskColor =
                    suspect.composite_risk_score >= 70
                      ? 'text-[#DC2626]'
                      : suspect.composite_risk_score >= 40
                        ? 'text-[#D97706]'
                        : 'text-[#15803D]';
                  const dispColor =
                    suspect.disposition === 'Escalated to Legal'
                      ? 'text-[#DC2626] font-semibold'
                      : suspect.disposition === 'Active Lead'
                        ? 'text-[#D97706] font-medium'
                        : suspect.disposition === 'Cleared'
                          ? 'text-[#15803D]'
                          : 'text-[#475569]';
                  return (
                    <tr
                      key={suspect.actor_user}
                      className="hover:bg-[#F8FAFC] transition-colors"
                    >
                      <td className="py-3 px-4 font-mono text-xs tabular-nums text-[#64748B]">
                        #{suspect.rank}
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-medium text-[#0F172A]">{suspect.display_name}</div>
                        <div className="font-mono text-xs text-[#64748B]">
                          {suspect.actor_user} · {suspect.branch}
                        </div>
                      </td>
                      <td className={`py-3 px-4 text-xs whitespace-nowrap ${dispColor}`}>
                        {suspect.disposition}
                      </td>
                      <td className={`py-3 px-4 text-right font-mono font-semibold tabular-nums ${riskColor}`}>
                        {suspect.composite_risk_score}/100
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-[#0F172A]">
                        {suspect.total_exfil_mb} MB
                      </td>
                      <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-[#475569]">
                        {suspect.ml_behavioral_score.toFixed(2)} / {suspect.nlp_email_score.toFixed(2)}
                      </td>
                      <td className="py-3 px-4 text-xs text-[#475569]">
                        {suspect.vectors_triggered.length > 0
                          ? suspect.vectors_triggered.join(' · ')
                          : 'Baseline Nominal'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => onInspectSuspect(suspect.actor_user)}
                          className="text-xs font-medium text-[#1D4ED8] hover:underline whitespace-nowrap"
                        >
                          Inspect Dossier
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
