import React from 'react';
import { RotateCcw } from 'lucide-react';
import { DEFAULT_DETECTION_CONFIG, RULE_CATALOG } from '../engine';
import type { DetectionConfig } from '../engine';

interface RuleMatrixViewProps {
  config: DetectionConfig;
  onConfigChange: (nextConfig: DetectionConfig) => void;
}

export const RuleMatrixView: React.FC<RuleMatrixViewProps> = ({ config, onConfigChange }) => {
  const updateNumericField = (
    key:
      | 'failedLoginThreshold'
      | 'workingHoursStart'
      | 'workingHoursEnd'
      | 'bulkDownloadFileThreshold'
      | 'bulkDownloadVolumeMbThreshold'
      | 'impossibleTravelKmThreshold',
    rawValue: string
  ) => {
    const parsed = Number(rawValue);
    if (Number.isNaN(parsed)) return;
    onConfigChange({
      ...config,
      [key]: parsed,
    });
  };

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Risk Scoring Model
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Deterministic 0–100 composite score mapping telemetry anomalies into three investigation tiers.
            </p>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="rounded-md border border-slate-800 bg-[#0b1120] p-4">
            <div className="flex items-baseline justify-between">
              <span className="text-sm font-semibold text-emerald-400">Low Risk</span>
              <span className="font-mono text-xs text-slate-400 tabular-nums">0 – 34</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Normal employee activity within corporate working hours, internal IP ranges, and approved access policies.
            </p>
          </div>

          <div className="rounded-md border border-slate-800 bg-[#0b1120] p-4">
            <div className="flex items-baseline justify-between">
              <span className="text-sm font-semibold text-amber-400">Medium Risk</span>
              <span className="font-mono text-xs text-slate-400 tabular-nums">35 – 69</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Unusual activity such as off-hours logins, cross-department role mismatches, impossible travel, or unapproved USB transfers.
            </p>
          </div>

          <div className="rounded-md border border-slate-800 bg-[#0b1120] p-4">
            <div className="flex items-baseline justify-between">
              <span className="text-sm font-semibold text-red-400">High Risk</span>
              <span className="font-mono text-xs text-slate-400 tabular-nums">70 – 100</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              Critical espionage indicators: multiple failed logins, bulk confidential downloads, suspicious external forwarding, or compounded threats.
            </p>
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Live Engine Thresholds
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Adjusting thresholds immediately re-evaluates all events through the Detection Engine module.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onConfigChange(DEFAULT_DETECTION_CONFIG)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0b1120] px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            <span>Restore Defaults</span>
          </button>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <label
              htmlFor="cfg-failed-logins"
              className="block text-xs font-medium text-slate-300"
            >
              Failed Login Threshold (attempts)
            </label>
            <input
              id="cfg-failed-logins"
              type="number"
              min={2}
              max={20}
              value={config.failedLoginThreshold}
              onChange={(e) => updateNumericField('failedLoginThreshold', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="cfg-work-start"
              className="block text-xs font-medium text-slate-300"
            >
              Working Hours Start (0–23h)
            </label>
            <input
              id="cfg-work-start"
              type="number"
              min={0}
              max={12}
              value={config.workingHoursStart}
              onChange={(e) => updateNumericField('workingHoursStart', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="cfg-work-end"
              className="block text-xs font-medium text-slate-300"
            >
              Working Hours End (12–23h)
            </label>
            <input
              id="cfg-work-end"
              type="number"
              min={12}
              max={23}
              value={config.workingHoursEnd}
              onChange={(e) => updateNumericField('workingHoursEnd', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="cfg-bulk-files"
              className="block text-xs font-medium text-slate-300"
            >
              Bulk Download Threshold (files)
            </label>
            <input
              id="cfg-bulk-files"
              type="number"
              min={2}
              max={200}
              value={config.bulkDownloadFileThreshold}
              onChange={(e) => updateNumericField('bulkDownloadFileThreshold', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="cfg-bulk-mb"
              className="block text-xs font-medium text-slate-300"
            >
              Bulk Volume Threshold (MB)
            </label>
            <input
              id="cfg-bulk-mb"
              type="number"
              min={25}
              max={5000}
              step={25}
              value={config.bulkDownloadVolumeMbThreshold}
              onChange={(e) => updateNumericField('bulkDownloadVolumeMbThreshold', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="cfg-travel-km"
              className="block text-xs font-medium text-slate-300"
            >
              Impossible Travel Threshold (km)
            </label>
            <input
              id="cfg-travel-km"
              type="number"
              min={100}
              max={15000}
              step={100}
              value={config.impossibleTravelKmThreshold}
              onChange={(e) => updateNumericField('impossibleTravelKmThreshold', e.target.value)}
              className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>
      </section>

      <section className="overflow-hidden rounded-lg border border-slate-800 bg-[#111827]">
        <div className="border-b border-slate-800 px-6 py-4">
          <h2 className="font-display text-base font-semibold text-slate-100">
            Active Detection Rules
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] border-collapse text-left">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0d1424] text-xs font-medium text-slate-400">
                <th scope="col" className="px-6 py-3">Rule ID</th>
                <th scope="col" className="px-6 py-3">Rule Name</th>
                <th scope="col" className="px-6 py-3">Target Risk</th>
                <th scope="col" className="px-6 py-3 text-right">Base Weight</th>
                <th scope="col" className="px-6 py-3">Trigger Condition</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {RULE_CATALOG.map((rule) => (
                <tr key={rule.ruleId} className="hover:bg-slate-800/40">
                  <td className="px-6 py-4 font-mono font-semibold text-slate-200 whitespace-nowrap">
                    {rule.ruleId}
                  </td>
                  <td className="px-6 py-4">
                    <div className="font-medium text-slate-100">{rule.ruleName}</div>
                    <div className="mt-0.5 text-slate-400">{rule.summary}</div>
                  </td>
                  <td className="px-6 py-4 whitespace-nowrap">
                    <span
                      className={`font-semibold ${
                        rule.targetRiskLevel === 'High Risk' ? 'text-red-400' : 'text-amber-400'
                      }`}
                    >
                      {rule.targetRiskLevel}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-right font-mono text-slate-200 tabular-nums whitespace-nowrap">
                    {rule.basePoints} / 100
                  </td>
                  <td className="px-6 py-4 text-slate-300 leading-relaxed max-w-md">
                    {rule.triggerCondition}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
