import { useEffect, useState } from 'react';
import type {
  CaseWorkspaceSnapshot,
  SuspectDisposition,
  SuspectLead,
  ThreatVector,
} from '../types/forensics';
import { RelationshipGraph } from './RelationshipGraph';

interface SuspectsGraphViewProps {
  data: CaseWorkspaceSnapshot;
  selectedSuspectUser: string | null;
  onSelectSuspect: (actorUser: string) => void;
  onUpdateDisposition: (actorUser: string, disposition: SuspectDisposition) => Promise<void>;
  onSaveNote: (actorUser: string, note: string) => Promise<void>;
  onJumpToEvent: (eventId: string) => void;
}

const VECTORS: ThreatVector[] = [
  'Confidential Information',
  'Suspicious Emails',
  'Unauthorised Access',
  'Internal Activities',
];

const DISPOSITIONS: SuspectDisposition[] = [
  'Active Lead',
  'Escalated to Legal',
  'Monitoring',
  'Cleared',
];

export function SuspectsGraphView({
  data,
  selectedSuspectUser,
  onSelectSuspect,
  onUpdateDisposition,
  onSaveNote,
  onJumpToEvent,
}: SuspectsGraphViewProps) {
  const activeSuspect: SuspectLead | null =
    data.suspects.find((s) => s.actor_user === selectedSuspectUser) ?? data.suspects[0] ?? null;

  const [noteDraft, setNoteDraft] = useState(activeSuspect?.investigator_note ?? '');
  const [savingNote, setSavingNote] = useState(false);

  useEffect(() => {
    setNoteDraft(activeSuspect?.investigator_note ?? '');
  }, [activeSuspect?.actor_user, activeSuspect?.investigator_note]);

  const suspectEvents = activeSuspect
    ? data.events.filter((e) => e.actor_user === activeSuspect.actor_user)
    : [];

  return (
    <div className="space-y-6">
      {/* Interactive Relationship Graph */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Cross-Source Entity Relationship Graph
            </h2>
            <p className="text-xs text-[#64748B]">
              Click any employee, IP address, sales asset, or external recipient node to trace correlated evidence
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-[#64748B]">
            {data.graph.nodes.length} nodes · {data.graph.edges.length} edges
          </span>
        </div>

        <RelationshipGraph
          nodes={data.graph.nodes}
          edges={data.graph.edges}
          events={data.events}
          selectedUser={activeSuspect?.actor_user ?? null}
          onSelectSuspect={onSelectSuspect}
        />
      </section>

      {/* Suspect Selector + Detailed Forensic Dossier */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <aside className="lg:col-span-4 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
          <div className="px-4 py-3 border-b border-[#E2E8F0] bg-[#F8FAFC]">
            <h3 className="font-display text-sm font-semibold text-[#0F172A]">
              Suspect Ranking & Disposition
            </h3>
          </div>
          <div className="divide-y divide-[#E2E8F0]">
            {data.suspects.map((s) => {
              const isSelected = activeSuspect?.actor_user === s.actor_user;
              return (
                <button
                  key={s.actor_user}
                  type="button"
                  onClick={() => onSelectSuspect(s.actor_user)}
                  className={`w-full text-left px-4 py-3 transition-colors ${
                    isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-sm text-[#0F172A]">
                      #{s.rank} {s.display_name}
                    </span>
                    <span
                      className={`font-mono text-xs font-semibold tabular-nums ${
                        s.composite_risk_score >= 70
                          ? 'text-[#DC2626]'
                          : s.composite_risk_score >= 40
                            ? 'text-[#D97706]'
                            : 'text-[#15803D]'
                      }`}
                    >
                      {s.composite_risk_score}/100
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs text-[#64748B]">
                    {s.disposition} · {s.alert_count} active alerts · {s.total_exfil_mb} MB
                  </div>
                </button>
              );
            })}
          </div>
        </aside>

        <section className="lg:col-span-8 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-5">
          {!activeSuspect ? (
            <div className="py-10 text-center text-sm text-[#64748B]">
              Select a suspect to inspect their behavioral baseline and chronological leak chain.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-[#E2E8F0]">
                <div>
                  <h3 className="font-display text-lg font-semibold text-[#0F172A]">
                    {activeSuspect.display_name}
                  </h3>
                  <div className="mt-1 text-xs text-[#475569]">
                    <span className="font-mono">{activeSuspect.actor_user}</span> · {activeSuspect.role} ·{' '}
                    {activeSuspect.department} · {activeSuspect.branch}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-[#64748B]">
                      Case Disposition
                    </label>
                    <select
                      value={activeSuspect.disposition}
                      onChange={(e) =>
                        void onUpdateDisposition(
                          activeSuspect.actor_user,
                          e.target.value as SuspectDisposition
                        )
                      }
                      className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] px-2.5 py-1 text-xs font-medium text-[#0F172A]"
                    >
                      {DISPOSITIONS.map((d) => (
                        <option key={d} value={d}>
                          {d}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="text-right">
                    <div className="text-xs text-[#64748B]">Composite Risk</div>
                    <div
                      className={`font-mono text-2xl font-semibold tabular-nums ${
                        activeSuspect.composite_risk_score >= 70
                          ? 'text-[#DC2626]'
                          : activeSuspect.composite_risk_score >= 40
                            ? 'text-[#D97706]'
                            : 'text-[#15803D]'
                      }`}
                    >
                      {activeSuspect.composite_risk_score}/100
                    </div>
                  </div>
                </div>
              </div>

              <p className="text-sm leading-relaxed text-[#334155]">
                {activeSuspect.kill_chain_summary}
              </p>

              {/* 4-Stage Kill-Chain Phase Progression */}
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-[#0F172A]">
                  Kill-Chain Phase Progression
                </h4>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                  {activeSuspect.kill_chain_phases.map((kp) => (
                    <div
                      key={kp.phase}
                      className={`rounded-md border p-3 text-xs ${
                        kp.detected
                          ? 'border-[#FECACA] bg-[#FEF2F2]/60'
                          : 'border-[#E2E8F0] bg-[#F8FAFC]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-medium text-[#0F172A]">{kp.phase}</span>
                        <span
                          className={`font-mono text-[11px] font-semibold ${
                            kp.detected ? 'text-[#DC2626]' : 'text-[#64748B]'
                          }`}
                        >
                          {kp.detected ? 'Detected' : 'Clear'}
                        </span>
                      </div>
                      <div className="mt-1 text-[11px] text-[#475569]">{kp.detail}</div>
                      {kp.event_ids.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {kp.event_ids.slice(0, 3).map((eid) => (
                            <button
                              key={eid}
                              type="button"
                              onClick={() => onJumpToEvent(eid)}
                              className="font-mono text-[11px] font-medium text-[#1D4ED8] hover:underline"
                            >
                              {eid}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Investigator Dossier Note */}
              <div className="space-y-2 pt-1">
                <label className="block text-xs font-semibold text-[#0F172A]">
                  Investigator Dossier Note (Included in Exported Report)
                </label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={noteDraft}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Record corroborating HR context, escalation rationale, or legal hold notes..."
                    className="flex-1 rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-1.5 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={savingNote}
                    onClick={async () => {
                      setSavingNote(true);
                      try {
                        await onSaveNote(activeSuspect.actor_user, noteDraft);
                      } finally {
                        setSavingNote(false);
                      }
                    }}
                    className="px-3.5 py-1.5 text-xs font-medium text-[#FFFFFF] bg-[#0F172A] rounded-md hover:bg-[#1E293B] disabled:opacity-50 whitespace-nowrap"
                  >
                    {savingNote ? 'Saving...' : 'Save Note'}
                  </button>
                </div>
              </div>

              {/* Baseline vs Observed Deviation + Vector Scores */}
              <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
                <div className="space-y-3">
                  <h4 className="text-xs font-semibold text-[#0F172A]">
                    Per-User Baseline vs. Observed Activity
                  </h4>
                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-[#475569]">Data Volume Transferred</span>
                      <span className="font-mono tabular-nums text-[#0F172A]">
                        {(activeSuspect.baseline.observed_bytes / 1_000_000).toFixed(1)} MB (baseline{' '}
                        {(activeSuspect.baseline.avg_daily_bytes / 1_000_000).toFixed(1)} MB)
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#475569]">Off-Hours Events</span>
                      <span className="font-mono tabular-nums text-[#0F172A]">
                        {activeSuspect.baseline.observed_off_hours_events} (baseline{' '}
                        {activeSuspect.baseline.avg_off_hours_events})
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#475569]">Confidential Asset Touches</span>
                      <span className="font-mono tabular-nums text-[#0F172A]">
                        {activeSuspect.baseline.observed_confidential_reads} (baseline{' '}
                        {activeSuspect.baseline.avg_confidential_reads})
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#475569]">ML Behavioral Outlier Score</span>
                      <span className="font-mono font-semibold tabular-nums text-[#1D4ED8]">
                        {activeSuspect.ml_behavioral_score.toFixed(2)} / 1.00
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#475569]">NLP Email Threat Score</span>
                      <span className="font-mono font-semibold tabular-nums text-[#1D4ED8]">
                        {activeSuspect.nlp_email_score.toFixed(2)} / 1.00
                      </span>
                    </div>
                  </div>
                </div>

                <div className="space-y-3">
                  <h4 className="text-xs font-semibold text-[#0F172A]">
                    Threat Vector Exposure
                  </h4>
                  <div className="space-y-2.5">
                    {VECTORS.map((vec) => {
                      const score = activeSuspect.vector_scores[vec] ?? 0;
                      return (
                        <div key={vec} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span className="text-[#475569]">{vec}</span>
                            <span className="font-mono tabular-nums text-[#0F172A]">{score}/100</span>
                          </div>
                          <div className="h-1.5 w-full rounded-full bg-[#F1F5F9]">
                            <div
                              className={`h-full rounded-full ${
                                score >= 70 ? 'bg-[#DC2626]' : score >= 35 ? 'bg-[#D97706]' : 'bg-[#CBD5E1]'
                              }`}
                              style={{ width: `${score}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Chronological Actor Event Chain */}
              <div className="pt-2 border-t border-[#E2E8F0]">
                <div className="mb-3 flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-[#0F172A]">
                    Chronological Actor Activity ({suspectEvents.length} events)
                  </h4>
                  <span className="font-mono text-xs text-[#64748B]">
                    IPs: {activeSuspect.primary_ips.join(', ')}
                  </span>
                </div>
                <div className="divide-y divide-[#E2E8F0] max-h-64 overflow-y-auto">
                  {suspectEvents.map((evt) => {
                    const isFlagged = activeSuspect.linked_event_ids.includes(evt.event_id);
                    return (
                      <div key={evt.event_id} className="flex items-start justify-between gap-3 py-2.5 text-xs">
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => onJumpToEvent(evt.event_id)}
                              className="font-mono font-semibold text-[#1D4ED8] hover:underline"
                            >
                              {evt.event_id}
                            </button>
                            <span className="text-[#94A3B8]">·</span>
                            <span className="font-mono tabular-nums text-[#64748B]">
                              {evt.timestamp.replace('T', ' ').replace('Z', ' UTC')}
                            </span>
                            <span className="text-[#94A3B8]">·</span>
                            <span className="font-medium text-[#0F172A]">{evt.action}</span>
                            {isFlagged && (
                              <>
                                <span className="text-[#94A3B8]">·</span>
                                <span className="font-medium text-[#DC2626]">Correlated Lead</span>
                              </>
                            )}
                          </div>
                          <div className="text-[#475569] truncate">{evt.payload.summary}</div>
                        </div>
                        <span className="font-mono text-[11px] text-[#64748B] shrink-0">
                          {evt.target_resource}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}
        </section>
      </div>
    </div>
  );
}
