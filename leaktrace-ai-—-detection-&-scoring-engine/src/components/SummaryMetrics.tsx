import React from 'react';
import type { EngineSummary } from '../engine';

interface SummaryMetricsProps {
  summary: EngineSummary;
}

export const SummaryMetrics: React.FC<SummaryMetricsProps> = ({ summary }) => {
  return (
    <section aria-label="Detection summary metrics" className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
      <div
        data-testid="metric-total-incidents"
        className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5"
      >
        <p className="text-xs font-medium text-slate-400">Total Detected Incidents</p>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-1.5">
          <span className="font-mono text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100 tabular-nums">
            {summary.totalDetectedIncidents}
          </span>
          <span className="font-mono text-[11px] sm:text-xs text-slate-400 tabular-nums">
            {summary.totalEventsScanned} scanned
          </span>
        </div>
      </div>

      <div
        data-testid="metric-high-risk"
        className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5"
      >
        <p className="text-xs font-medium text-slate-400">High-Risk Incidents</p>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-1.5">
          <span className="font-mono text-2xl sm:text-3xl font-semibold tracking-tight text-red-400 tabular-nums">
            {summary.highRiskCount}
          </span>
          <span className="font-mono text-[11px] sm:text-xs text-red-300/80 tabular-nums">
            Score 70–100
          </span>
        </div>
      </div>

      <div
        data-testid="metric-medium-risk"
        className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5"
      >
        <p className="text-xs font-medium text-slate-400">Medium-Risk Incidents</p>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-1.5">
          <span className="font-mono text-2xl sm:text-3xl font-semibold tracking-tight text-amber-400 tabular-nums">
            {summary.mediumRiskCount}
          </span>
          <span className="font-mono text-[11px] sm:text-xs text-amber-300/80 tabular-nums">
            Score 35–69
          </span>
        </div>
      </div>

      <div
        data-testid="metric-avg-score"
        className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5"
      >
        <p className="text-xs font-medium text-slate-400">Average Risk Score</p>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-1.5">
          <span className="font-mono text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100 tabular-nums">
            {summary.averageRiskScore}
            <span className="text-sm sm:text-base font-normal text-slate-400"> / 100</span>
          </span>
          <span className="font-mono text-[11px] sm:text-xs text-emerald-400 tabular-nums">
            {summary.lowRiskCount} normal
          </span>
        </div>
      </div>
    </section>
  );
};
