import React from 'react';
import { X } from 'lucide-react';
import type { DetectionResult } from '../engine';
import { formatEventTimestamp } from './DetectionTable';

interface EventInspectorProps {
  result: DetectionResult | null;
  onClose: () => void;
}

export const EventInspector: React.FC<EventInspectorProps> = ({ result, onClose }) => {
  if (!result) {
    return (
      <aside
        aria-label="Event inspection panel"
        className="rounded-lg border border-slate-800 bg-[#111827] p-5"
      >
        <h2 className="font-display text-sm font-semibold text-slate-200">
          Detection Breakdown
        </h2>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          Select any event row in the detection table to inspect matched rules, score weighting, and raw telemetry fields.
        </p>
      </aside>
    );
  }

  const scoreTone =
    result.riskLevel === 'High Risk'
      ? 'text-red-400'
      : result.riskLevel === 'Medium Risk'
        ? 'text-amber-400'
        : 'text-emerald-400';

  return (
    <aside
      aria-label="Selected event inspection panel"
      className="rounded-lg border border-slate-800 bg-[#111827] p-5"
    >
      <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <p className="font-mono text-xs text-slate-400 tabular-nums">
            {result.eventId} · {result.employeeId}
          </p>
          <h2 className="mt-1 font-display text-base font-semibold text-slate-100">
            {result.activityLabel}
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close inspection panel"
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200 cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="mt-4 flex items-baseline justify-between border-b border-slate-800 pb-4">
        <div>
          <p className="text-xs text-slate-400">Classification</p>
          <p className={`mt-0.5 text-sm font-semibold ${scoreTone}`}>{result.riskLevel}</p>
        </div>
        <div className="text-right">
          <p className="text-xs text-slate-400">Composite Score</p>
          <p className="mt-0.5 font-mono text-2xl font-semibold text-slate-100 tabular-nums">
            {result.riskScore}
            <span className="text-sm font-normal text-slate-500"> / 100</span>
          </p>
        </div>
      </div>

      <dl className="mt-4 space-y-2.5 text-xs">
        <div className="flex justify-between gap-4">
          <dt className="text-slate-400">Subject</dt>
          <dd className="text-right text-slate-200">
            {result.employeeName ?? result.employeeId}
            {result.department ? ` (${result.department})` : ''}
          </dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-slate-400">Timestamp</dt>
          <dd className="text-right font-mono text-slate-200 tabular-nums">
            {formatEventTimestamp(result.timestamp)}
          </dd>
        </div>
        <div className="flex justify-between gap-4">
          <dt className="text-slate-400">Source IP</dt>
          <dd className="text-right font-mono text-slate-200 tabular-nums">
            {result.ipAddress}
          </dd>
        </div>
        {result.location && (
          <div className="flex justify-between gap-4">
            <dt className="text-slate-400">Origin</dt>
            <dd className="text-right text-slate-200">{result.location}</dd>
          </div>
        )}
        {result.rawEvent.resource && (
          <div className="flex justify-between gap-4">
            <dt className="shrink-0 text-slate-400">Resource</dt>
            <dd
              title={result.rawEvent.resource}
              className="min-w-0 truncate text-right font-mono text-slate-200"
            >
              {result.rawEvent.resource}
            </dd>
          </div>
        )}
      </dl>

      <div className="mt-5 border-t border-slate-800 pt-4">
        <h3 className="text-xs font-semibold text-slate-200">
          Triggered Rules ({result.matchedRules.length})
        </h3>
        {result.matchedRules.length === 0 ? (
          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            No anomaly thresholds exceeded. Event scored using baseline policy weight ({result.riskScore} / 100).
          </p>
        ) : (
          <ul className="mt-3 space-y-3">
            {result.matchedRules.map((rule) => (
              <li
                key={rule.ruleId}
                className="rounded-md border border-slate-800 bg-[#0b1120] p-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-mono text-[11px] font-semibold text-slate-300">
                    {rule.ruleId} · {rule.ruleName}
                  </span>
                  <span className="font-mono text-[11px] font-semibold text-slate-200 tabular-nums whitespace-nowrap shrink-0">
                    +{rule.points} pts
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  {rule.reason}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="mt-5 border-t border-slate-800 pt-4">
        <h3 className="text-xs font-semibold text-slate-200">Raw Telemetry Payload</h3>
        <pre className="mt-2 max-h-48 overflow-auto rounded-md border border-slate-800 bg-[#0b1120] p-3 font-mono text-[11px] leading-relaxed text-slate-300">
          {JSON.stringify(result.rawEvent, null, 2)}
        </pre>
      </div>
    </aside>
  );
};
