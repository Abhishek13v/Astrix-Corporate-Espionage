import { useMemo, useState } from 'react';
import type {
  CaseWorkspaceSnapshot,
  DetectionPolicyConfig,
  ThreatVector,
  TwoStageMode,
} from '../types/forensics';

interface VectorIntelligenceViewProps {
  data: CaseWorkspaceSnapshot;
  onUpdatePolicy: (patch: Partial<DetectionPolicyConfig>) => Promise<void>;
  onJumpToEvent: (eventId: string) => void;
  onInspectSuspect: (actorUser: string) => void;
}

function highlightPhrases(text: string, phrases: string[] | undefined) {
  if (!phrases || phrases.length === 0) return text;
  const escaped = phrases
    .filter((p) => p.trim().length > 1)
    .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (escaped.length === 0) return text;
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);
  return parts.map((part, idx) => {
    const isMatch = escaped.some((p) => new RegExp(`^${p}$`, 'i').test(part));
    return isMatch ? (
      <mark key={idx} className="rounded-xs bg-[#FEE2E2] px-1 text-[#991B1B] font-medium">
        {part}
      </mark>
    ) : (
      <span key={idx}>{part}</span>
    );
  });
}

export function VectorIntelligenceView({
  data,
  onUpdatePolicy,
  onJumpToEvent,
  onInspectSuspect,
}: VectorIntelligenceViewProps) {
  const [activeVector, setActiveVector] = useState<ThreatVector>('Confidential Information');
  const [savingPolicy, setSavingPolicy] = useState(false);

  const applyPolicy = async (patch: Partial<DetectionPolicyConfig>) => {
    setSavingPolicy(true);
    try {
      await onUpdatePolicy(patch);
    } finally {
      setSavingPolicy(false);
    }
  };

  // Confidential Information events & assets
  const confidentialEvents = useMemo(
    () =>
      data.events.filter(
        (e) =>
          (e.source_type === 'file_activity' || e.source_type === 'network') &&
          (/pricing|client_roster|key_accounts|margin|confidential|q4_sales|contract|mega|competitor|zip/i.test(
            `${e.target_resource} ${e.payload.summary}`
          ) ||
            (e.payload.bytes ?? 0) >= 1_000_000)
      ),
    [data.events]
  );

  // Email events paired with NLP alerts
  const emailRecords = useMemo(() => {
    const emailEvents = data.events.filter((e) => e.source_type === 'email');
    return emailEvents.map((evt) => {
      const matchedAlerts = data.alerts.filter((a) => a.linked_event_ids.includes(evt.event_id));
      const maxConfidence = matchedAlerts.reduce((m, a) => Math.max(m, a.confidence), 0);
      const phrases = Array.from(new Set(matchedAlerts.flatMap((a) => a.matched_phrases ?? [])));
      return {
        evt,
        alerts: matchedAlerts,
        score: maxConfidence,
        phrases,
      };
    });
  }, [data.events, data.alerts]);

  // Internal Activities events (staging, USB, log clear)
  const internalEvents = useMemo(
    () =>
      data.events.filter(
        (e) =>
          e.source_type === 'file_activity' &&
          (/zip|tar|usb|clear_log|delete_audit|archive/i.test(`${e.action} ${e.target_resource}`) ||
            e.action.toUpperCase().includes('BULK'))
      ),
    [data.events]
  );

  // Unauthorised Access events
  const accessEvents = useMemo(
    () => data.events.filter((e) => e.source_type === 'auth'),
    [data.events]
  );

  // Source IP origin intelligence across all case events
  const ipIntelligence = useMemo(() => {
    const map = new Map<
      string,
      {
        ip: string;
        classification: 'Corporate Subnet' | 'External / Exit Node';
        actors: Set<string>;
        eventCount: number;
        failedAuths: number;
        bytes: number;
      }
    >();
    for (const evt of data.events) {
      const existing = map.get(evt.actor_ip) ?? {
        ip: evt.actor_ip,
        classification: evt.actor_ip.startsWith('10.') ? 'Corporate Subnet' : 'External / Exit Node',
        actors: new Set<string>(),
        eventCount: 0,
        failedAuths: 0,
        bytes: 0,
      };
      existing.actors.add(evt.actor_user);
      existing.eventCount += 1;
      if (evt.payload.status?.toUpperCase() === 'FAILED') existing.failedAuths += 1;
      existing.bytes += evt.payload.bytes ?? 0;
      map.set(evt.actor_ip, existing);
    }
    return Array.from(map.values()).sort((a, b) => {
      if (a.classification !== b.classification) {
        return a.classification === 'External / Exit Node' ? -1 : 1;
      }
      return b.bytes - a.bytes;
    });
  }, [data.events]);

  const vectorAlerts = data.alerts.filter((a) => a.vector === activeVector);

  return (
    <div className="space-y-6">
      {/* Live Enterprise Pipeline & Policy Control Bar */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Live Detection Policy & Two-Stage Compute Controls
            </h2>
            <p className="text-xs text-[#64748B]">
              Adjusting thresholds or two-stage gating immediately re-evaluates all events and recalculates SDG 9, 12, and 16 metrics
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-[#475569]">
            {savingPolicy
              ? 'Recomputing pipeline...'
              : `${data.sdg_metrics.sdg12.estimated_compute_saved_pct}% ML compute saved · ${data.sdg_metrics.sdg9.latency_per_1k_events_ms} ms / 1k events`}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 pt-3 border-t border-[#E2E8F0] md:grid-cols-2 xl:grid-cols-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-[#475569]">
              SDG 12 Two-Stage Execution Mode
            </label>
            <select
              value={data.policy.two_stage_mode}
              disabled={savingPolicy}
              onChange={(e) => void applyPolicy({ two_stage_mode: e.target.value as TwoStageMode })}
              className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-1.5 text-xs text-[#0F172A]"
            >
              <option value="strict_rule_gate">Strict Rule Gate (Max Efficiency)</option>
              <option value="balanced_two_stage">Balanced Two-Stage (Recommended)</option>
              <option value="deep_full_scan">Deep Full Scan (All Events to ML/NLP)</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-[#475569]">DLP Exfiltration Threshold</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {data.policy.confidential_mb_threshold} MB
              </span>
            </div>
            <input
              type="range"
              min={1}
              max={30}
              step={1}
              value={data.policy.confidential_mb_threshold}
              onChange={(e) =>
                void applyPolicy({ confidential_mb_threshold: Number(e.target.value) })
              }
              className="w-full accent-[#1D4ED8]"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-[#475569]">NLP Email Cutoff</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {data.policy.nlp_email_threshold.toFixed(2)}
              </span>
            </div>
            <input
              type="range"
              min={0.35}
              max={0.9}
              step={0.05}
              value={data.policy.nlp_email_threshold}
              onChange={(e) =>
                void applyPolicy({ nlp_email_threshold: Number(e.target.value) })
              }
              className="w-full accent-[#1D4ED8]"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-[#475569]">ML Behavioral Anomaly Cutoff</span>
              <span className="font-mono font-semibold tabular-nums text-[#0F172A]">
                {data.policy.ml_anomaly_threshold.toFixed(2)}
              </span>
            </div>
            <input
              type="range"
              min={0.4}
              max={0.9}
              step={0.05}
              value={data.policy.ml_anomaly_threshold}
              onChange={(e) =>
                void applyPolicy({ ml_anomaly_threshold: Number(e.target.value) })
              }
              className="w-full accent-[#1D4ED8]"
            />
          </div>
        </div>
      </section>

      {/* Threat Vector Selector */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#E2E8F0]/60 rounded-lg">
          {(
            [
              'Confidential Information',
              'Suspicious Emails',
              'Internal Activities',
              'Unauthorised Access',
            ] as ThreatVector[]
          ).map((vec) => {
            const count = data.alerts.filter((a) => a.vector === vec).length;
            const isActive = activeVector === vec;
            return (
              <button
                key={vec}
                type="button"
                onClick={() => setActiveVector(vec)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                {vec} ({count})
              </button>
            );
          })}
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-[#475569]">
          <input
            type="checkbox"
            checked={
              activeVector === 'Confidential Information'
                ? data.policy.enable_vector_confidential
                : activeVector === 'Suspicious Emails'
                  ? data.policy.enable_vector_email
                  : activeVector === 'Internal Activities'
                    ? data.policy.enable_vector_internal
                    : data.policy.enable_vector_access
            }
            onChange={(e) => {
              const checked = e.target.checked;
              if (activeVector === 'Confidential Information') {
                void applyPolicy({ enable_vector_confidential: checked });
              } else if (activeVector === 'Suspicious Emails') {
                void applyPolicy({ enable_vector_email: checked });
              } else if (activeVector === 'Internal Activities') {
                void applyPolicy({ enable_vector_internal: checked });
              } else {
                void applyPolicy({ enable_vector_access: checked });
              }
            }}
            className="rounded border-[#CBD5E1] accent-[#1D4ED8]"
          />
          <span>Detector Active for {activeVector}</span>
        </label>
      </div>

      {/* Specialized Vector Workspace */}
      {activeVector === 'Confidential Information' && (
        <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
          <div className="px-5 py-4 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-[#0F172A]">
                Confidential Sales Data & Egress Monitor
              </h3>
              <p className="text-xs text-[#64748B]">
                Tracks exports, staging archives, and external network uploads exceeding {data.policy.confidential_mb_threshold} MB policy threshold
              </p>
            </div>
            <span className="font-mono text-xs tabular-nums text-[#DC2626] font-semibold">
              {confidentialEvents
                .reduce((acc, e) => acc + (e.payload.bytes ?? 0), 0) / 1_000_000 > 0
                ? `${(
                    confidentialEvents.reduce((acc, e) => acc + (e.payload.bytes ?? 0), 0) /
                    1_000_000
                  ).toFixed(1)} MB flagged volume`
                : '0.0 MB'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                  <th className="py-2.5 px-4">Event</th>
                  <th className="py-2.5 px-4">Actor</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Target Asset / Endpoint</th>
                  <th className="py-2.5 px-4 text-right">Payload</th>
                  <th className="py-2.5 px-4">Policy Evaluation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {confidentialEvents.map((evt) => {
                  const mb = (evt.payload.bytes ?? 0) / 1_000_000;
                  const exceeds = mb >= data.policy.confidential_mb_threshold;
                  return (
                    <tr key={evt.event_id} className="hover:bg-[#F8FAFC]">
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => onJumpToEvent(evt.event_id)}
                          className="font-mono font-medium text-[#1D4ED8] hover:underline"
                        >
                          {evt.event_id}
                        </button>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => onInspectSuspect(evt.actor_user)}
                          className="font-mono text-[#0F172A] hover:text-[#1D4ED8] hover:underline"
                        >
                          {evt.actor_user}
                        </button>
                      </td>
                      <td className="py-3 px-4 font-mono text-[#475569]">{evt.action}</td>
                      <td className="py-3 px-4 font-medium text-[#0F172A]">{evt.target_resource}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                        {mb.toFixed(1)} MB
                      </td>
                      <td className="py-3 px-4">
                        <span className={exceeds ? 'font-medium text-[#DC2626]' : 'text-[#64748B]'}>
                          {exceeds ? 'Exceeds DLP Policy' : 'Below Threshold'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {activeVector === 'Suspicious Emails' && (
        <section className="space-y-3">
          {emailRecords.length === 0 ? (
            <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] py-10 text-center text-sm text-[#64748B]">
              No corporate email artifacts ingested in this case.
            </div>
          ) : (
            emailRecords.map(({ evt, score, phrases, alerts }) => {
              const isHighRisk = score >= data.policy.nlp_email_threshold || alerts.length > 0;
              return (
                <article
                  key={evt.event_id}
                  className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-[#64748B]">
                        <button
                          type="button"
                          onClick={() => onJumpToEvent(evt.event_id)}
                          className="font-mono font-semibold text-[#1D4ED8] hover:underline"
                        >
                          {evt.event_id}
                        </button>
                        <span>·</span>
                        <span className="font-mono tabular-nums">
                          {evt.timestamp.replace('T', ' ').replace('Z', ' UTC')}
                        </span>
                        <span>·</span>
                        <span>{evt.action}</span>
                        {evt.payload.attachment && (
                          <>
                            <span>·</span>
                            <span className="font-mono text-[#DC2626]">
                              Attachment: {evt.payload.attachment}
                            </span>
                          </>
                        )}
                      </div>
                      <h3 className="mt-1 font-display text-sm font-semibold text-[#0F172A]">
                        {evt.payload.subject ?? '(No Subject)'}
                      </h3>
                    </div>

                    <div className="text-right text-xs">
                      <div
                        className={`font-mono font-semibold tabular-nums ${
                          isHighRisk ? 'text-[#DC2626]' : 'text-[#15803D]'
                        }`}
                      >
                        NLP Risk {score.toFixed(2)} / 1.00
                      </div>
                      <div className="text-[#64748B]">
                        {isHighRisk ? 'Flagged by Policy' : 'Routine Correspondence'}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-2 text-xs text-[#475569] sm:grid-cols-2">
                    <div>
                      <span className="font-medium text-[#0F172A]">From:</span>{' '}
                      <span className="font-mono">{evt.payload.sender ?? evt.actor_user}</span>
                    </div>
                    <div>
                      <span className="font-medium text-[#0F172A]">To:</span>{' '}
                      <span className="font-mono">{evt.payload.recipient ?? evt.target_resource}</span>
                    </div>
                  </div>

                  <p className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs leading-relaxed text-[#334155]">
                    {highlightPhrases(evt.payload.summary, phrases)}
                  </p>
                </article>
              );
            })
          )}
        </section>
      )}

      {activeVector === 'Internal Activities' && (
        <div className="space-y-6">
          <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E2E8F0]">
              <h3 className="font-display text-base font-semibold text-[#0F172A]">
                Per-User Behavioral Baseline & Insider Outlier Matrix
              </h3>
              <p className="text-xs text-[#64748B]">
                Compares observed transfer volume, off-hours cadence, and confidential reads against each employee's historical baseline
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                    <th className="py-2.5 px-4">Employee</th>
                    <th className="py-2.5 px-4 text-right">Observed vs. Baseline MB</th>
                    <th className="py-2.5 px-4 text-right">Off-Hours Events</th>
                    <th className="py-2.5 px-4 text-right">Confidential Reads</th>
                    <th className="py-2.5 px-4 text-right">ML Outlier Score</th>
                    <th className="py-2.5 px-4">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {data.suspects.map((s) => {
                    const b = s.baseline;
                    const flagged = b.anomaly_score >= data.policy.ml_anomaly_threshold;
                    return (
                      <tr key={s.actor_user} className="hover:bg-[#F8FAFC]">
                        <td className="py-3 px-4">
                          <button
                            type="button"
                            onClick={() => onInspectSuspect(s.actor_user)}
                            className="font-medium text-[#0F172A] hover:text-[#1D4ED8] hover:underline"
                          >
                            {s.display_name}
                          </button>
                          <div className="font-mono text-[11px] text-[#64748B]">{s.role}</div>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                          {(b.observed_bytes / 1_000_000).toFixed(1)} MB /{' '}
                          <span className="text-[#64748B]">{(b.avg_daily_bytes / 1_000_000).toFixed(1)} MB</span>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                          {b.observed_off_hours_events}{' '}
                          <span className="text-[#64748B]">(avg {b.avg_off_hours_events})</span>
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                          {b.observed_confidential_reads}{' '}
                          <span className="text-[#64748B]">(avg {b.avg_confidential_reads})</span>
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono font-semibold tabular-nums ${
                            flagged ? 'text-[#DC2626]' : 'text-[#15803D]'
                          }`}
                        >
                          {b.anomaly_score.toFixed(2)}
                        </td>
                        <td className="py-3 px-4">
                          <span className={flagged ? 'font-medium text-[#DC2626]' : 'text-[#64748B]'}>
                            {flagged ? 'Behavioral Anomaly' : 'Within Baseline'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5">
            <h4 className="mb-3 font-display text-sm font-semibold text-[#0F172A]">
              Staging Archives, Removable Media & Audit Evasion Events
            </h4>
            <div className="divide-y divide-[#E2E8F0]">
              {internalEvents.map((evt) => (
                <div key={evt.event_id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <button
                      type="button"
                      onClick={() => onJumpToEvent(evt.event_id)}
                      className="font-mono font-medium text-[#1D4ED8] hover:underline"
                    >
                      {evt.event_id}
                    </button>
                    <span className="text-[#94A3B8]">·</span>
                    <span className="font-mono text-[#0F172A]">{evt.actor_user}</span>
                    <span className="text-[#94A3B8]">·</span>
                    <span className="font-medium text-[#0F172A]">{evt.action}</span>
                    <span className="text-[#94A3B8]">·</span>
                    <span className="truncate text-[#475569]">{evt.payload.summary}</span>
                  </div>
                  <span className="font-mono text-[#64748B]">{evt.target_resource}</span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {activeVector === 'Unauthorised Access' && (
        <div className="space-y-6">
          <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
            <div className="px-5 py-4 border-b border-[#E2E8F0]">
              <h3 className="font-display text-base font-semibold text-[#0F172A]">
                Source IP Origin & Reputation Summary
              </h3>
              <p className="text-xs text-[#64748B]">
                Aggregates unique corporate subnets vs. external exit nodes observed across all ingested artifacts
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                    <th className="py-2.5 px-4">Source IP</th>
                    <th className="py-2.5 px-4">Origin Classification</th>
                    <th className="py-2.5 px-4">Linked Employees</th>
                    <th className="py-2.5 px-4 text-right">Events</th>
                    <th className="py-2.5 px-4 text-right">Failed Auth</th>
                    <th className="py-2.5 px-4 text-right">Total Volume</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {ipIntelligence.map((row) => (
                    <tr key={row.ip} className="hover:bg-[#F8FAFC]">
                      <td className="py-2.5 px-4 font-mono font-medium text-[#0F172A]">{row.ip}</td>
                      <td className="py-2.5 px-4">
                        <span
                          className={
                            row.classification === 'External / Exit Node'
                              ? 'font-medium text-[#DC2626]'
                              : 'text-[#15803D]'
                          }
                        >
                          {row.classification}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[#475569]">
                        {Array.from(row.actors).join(', ')}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                        {row.eventCount}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#DC2626]">
                        {row.failedAuths}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-[#0F172A]">
                        {(row.bytes / 1_000_000).toFixed(1)} MB
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
          <div className="px-5 py-4 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-[#0F172A]">
                Authentication, VPN Exit Nodes & Privilege Escalations
              </h3>
              <p className="text-xs text-[#64748B]">
                Monitoring off-hours policy window ({String(data.policy.off_hours_start_utc).padStart(2, '0')}:00–
                {String(data.policy.off_hours_end_utc).padStart(2, '0')}:00 UTC), brute-force bursts, and restricted shares
              </p>
            </div>
            <span className="font-mono text-xs tabular-nums text-[#475569]">
              {vectorAlerts.length} access alerts active
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                  <th className="py-2.5 px-4">Event</th>
                  <th className="py-2.5 px-4">Timestamp (UTC)</th>
                  <th className="py-2.5 px-4">User</th>
                  <th className="py-2.5 px-4">Source IP / Location</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {accessEvents.map((evt) => {
                  const externalIp = !evt.actor_ip.startsWith('10.');
                  const failed = evt.payload.status?.toUpperCase() === 'FAILED';
                  return (
                    <tr key={evt.event_id} className="hover:bg-[#F8FAFC]">
                      <td className="py-2.5 px-4">
                        <button
                          type="button"
                          onClick={() => onJumpToEvent(evt.event_id)}
                          className="font-mono font-medium text-[#1D4ED8] hover:underline"
                        >
                          {evt.event_id}
                        </button>
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-[#475569]">
                        {evt.timestamp.replace('T', ' ').replace('Z', '')}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[#0F172A]">{evt.actor_user}</td>
                      <td className="py-2.5 px-4">
                        <span className={`font-mono ${externalIp ? 'font-medium text-[#DC2626]' : 'text-[#475569]'}`}>
                          {evt.actor_ip}
                        </span>
                        {evt.payload.location && (
                          <span className="text-[#64748B]"> · {evt.payload.location}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[#0F172A]">
                        {evt.action} ({evt.target_resource})
                      </td>
                      <td className="py-2.5 px-4">
                        <span className={failed ? 'font-medium text-[#DC2626]' : 'text-[#15803D]'}>
                          {evt.payload.status ?? 'SUCCESS'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
        </div>
      )}
    </div>
  );
}
