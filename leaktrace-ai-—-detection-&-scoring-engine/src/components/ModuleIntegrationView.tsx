import React, { useState } from 'react';
import { Check, Copy, Play } from 'lucide-react';
import { DetectionEngine } from '../engine';
import type { DetectionConfig, DetectionResult, TelemetryEvent } from '../engine';

interface ModuleIntegrationViewProps {
  config: DetectionConfig;
}

const DEFAULT_SAMPLE_PAYLOAD = JSON.stringify(
  {
    id: 'EVT-9901',
    employeeId: 'EMP-5099',
    employeeName: 'Jordan Reyes',
    department: 'Product Engineering',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T01:40:00-08:00',
    ipAddress: '198.51.100.88',
    location: 'Unknown VPN Endpoint',
    resource: '/source/core-encryption-weights',
    details: {
      fileCount: 28,
      dataVolumeMb: 440,
      classification: 'RESTRICTED',
      roleMismatch: true,
    },
  },
  null,
  2
);

const INTEGRATION_SNIPPET = `import { DetectionEngine } from './engine';

const engine = new DetectionEngine({
  workingHoursStart: 8,
  workingHoursEnd: 19,
  failedLoginThreshold: 4,
  bulkDownloadFileThreshold: 10,
});

const results = engine.evaluateBatch(telemetryLogs);
const summary = engine.summarize(results);`;

export const ModuleIntegrationView: React.FC<ModuleIntegrationViewProps> = ({ config }) => {
  const [rawJson, setRawJson] = useState(DEFAULT_SAMPLE_PAYLOAD);
  const [parseError, setParseError] = useState<string | null>(null);
  const [evalOutput, setEvalOutput] = useState<DetectionResult | null>(() => {
    const engine = new DetectionEngine(config);
    return engine.evaluateEvent(JSON.parse(DEFAULT_SAMPLE_PAYLOAD) as TelemetryEvent);
  });
  const [copied, setCopied] = useState(false);

  const handleRunPayload = () => {
    try {
      const parsed = JSON.parse(rawJson) as TelemetryEvent;
      if (!parsed.id || !parsed.employeeId || !parsed.activityType || !parsed.timestamp || !parsed.ipAddress) {
        setParseError(
          'Payload requires id, employeeId, activityType, timestamp, and ipAddress fields.'
        );
        return;
      }
      setParseError(null);
      const engine = new DetectionEngine(config);
      setEvalOutput(engine.evaluateEvent({ ...parsed, details: parsed.details ?? {} }));
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Invalid JSON payload.');
    }
  };

  const handleCopySnippet = async () => {
    try {
      await navigator.clipboard.writeText(INTEGRATION_SNIPPET);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              Reusable Engine Integration
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Import the standalone module into any LEAKTRACE AI pipeline, Express API, or dashboard.
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopySnippet}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                <span>Copy Snippet</span>
              </>
            )}
          </button>
        </div>

        <pre className="mt-4 overflow-x-auto rounded-md border border-slate-800 bg-[#0b1120] p-4 font-mono text-xs leading-relaxed text-slate-200">
          {INTEGRATION_SNIPPET}
        </pre>

        <div className="mt-5 space-y-3 border-t border-slate-800 pt-5 text-xs text-slate-300">
          <h3 className="font-semibold text-slate-100">Exported Module Surface</h3>
          <ul className="space-y-2 font-mono text-slate-400">
            <li>
              <span className="text-slate-200">DetectionEngine</span> — Configurable class with{' '}
              <code>evaluateEvent()</code>, <code>evaluateBatch()</code>, and{' '}
              <code>summarize()</code>
            </li>
            <li>
              <span className="text-slate-200">evaluateActivityBatch(events, config?)</span> — Stateless batch scorer
            </li>
            <li>
              <span className="text-slate-200">evaluateActivityEvent(event, context?, config?)</span> — Single-event evaluator
            </li>
            <li>
              <span className="text-slate-200">RULE_CATALOG &amp; DEFAULT_DETECTION_CONFIG</span> — Rule metadata and defaults
            </li>
          </ul>
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-[#111827] p-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-100">
              JSON Sandbox Evaluator
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              Edit a raw telemetry event payload and execute <code>engine.evaluateEvent()</code> live.
            </p>
          </div>
          <button
            type="button"
            onClick={handleRunPayload}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Run Engine</span>
          </button>
        </div>

        <label htmlFor="sandbox-json-input" className="sr-only">
          Telemetry event JSON payload
        </label>
        <textarea
          id="sandbox-json-input"
          value={rawJson}
          onChange={(e) => setRawJson(e.target.value)}
          rows={12}
          spellCheck={false}
          className="mt-4 w-full rounded-md border border-slate-700 bg-[#0b1120] p-3 font-mono text-xs leading-relaxed text-slate-200 focus:border-blue-500 focus:outline-none"
        />

        {parseError && (
          <p role="alert" className="mt-2 text-xs text-red-400">
            {parseError}
          </p>
        )}

        {evalOutput && !parseError && (
          <div className="mt-4 rounded-md border border-slate-800 bg-[#0b1120] p-4">
            <div className="flex items-baseline justify-between gap-4 border-b border-slate-800 pb-3">
              <span
                className={`text-sm font-semibold ${
                  evalOutput.riskLevel === 'High Risk'
                    ? 'text-red-400'
                    : evalOutput.riskLevel === 'Medium Risk'
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                }`}
              >
                {evalOutput.riskLevel}
              </span>
              <span className="font-mono text-lg font-semibold text-slate-100 tabular-nums">
                {evalOutput.riskScore} / 100
              </span>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-300">{evalOutput.reason}</p>
          </div>
        )}
      </section>
    </div>
  );
};
