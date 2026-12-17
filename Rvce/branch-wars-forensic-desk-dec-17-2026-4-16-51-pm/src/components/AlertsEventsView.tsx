import { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import type {
  AlertTriageStatus,
  ForensicAlert,
  ForensicEvent,
  SeverityLevel,
  SourceType,
  ThreatVector,
} from '../types/forensics';

interface AlertsEventsViewProps {
  alerts: ForensicAlert[];
  events: ForensicEvent[];
  highlightedEventId: string | null;
  onTriageAlert: (alertId: string, status: AlertTriageStatus, note?: string) => Promise<void>;
  onClearHighlight: () => void;
}

const TRIAGE_OPTIONS: AlertTriageStatus[] = [
  'Open',
  'Investigating',
  'Confirmed',
  'False Positive',
];

export function AlertsEventsView({
  alerts,
  events,
  highlightedEventId,
  onTriageAlert,
  onClearHighlight,
}: AlertsEventsViewProps) {
  const [subTab, setSubTab] = useState<'alerts' | 'events'>(highlightedEventId ? 'events' : 'alerts');
  const [vectorFilter, setVectorFilter] = useState<ThreatVector | 'All'>('All');
  const [stageFilter, setStageFilter] = useState<'All' | 'Stage 1: Rule Engine' | 'Stage 2: ML/NLP Scorer'>('All');
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'All'>('All');
  const [triageFilter, setTriageFilter] = useState<AlertTriageStatus | 'All'>('All');
  const [sourceFilter, setSourceFilter] = useState<SourceType | 'All'>('All');
  const [query, setQuery] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<ForensicEvent | null>(() =>
    highlightedEventId ? events.find((e) => e.event_id === highlightedEventId) ?? null : null
  );

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return alerts.filter((alt) => {
      if (vectorFilter !== 'All' && alt.vector !== vectorFilter) return false;
      if (stageFilter !== 'All' && alt.stage !== stageFilter) return false;
      if (severityFilter !== 'All' && alt.severity !== severityFilter) return false;
      if (triageFilter !== 'All' && alt.triage_status !== triageFilter) return false;
      if (
        q &&
        !`${alt.alert_id} ${alt.rule_or_model} ${alt.actor_user} ${alt.reason} ${alt.linked_event_ids.join(' ')}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [alerts, vectorFilter, stageFilter, severityFilter, triageFilter, query]);

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((evt) => {
      if (sourceFilter !== 'All' && evt.source_type !== sourceFilter) return false;
      if (
        q &&
        !`${evt.event_id} ${evt.actor_user} ${evt.actor_ip} ${evt.target_resource} ${evt.action} ${evt.payload.summary}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [events, sourceFilter, query]);

  const jumpToEvent = (eventId: string) => {
    const found = events.find((e) => e.event_id === eventId) ?? null;
    setSelectedEvent(found);
    setSubTab('events');
  };

  const exportCsv = () => {
    const escapeCell = (val: unknown) => `"${String(val ?? '').replace(/"/g, '""')}"`;
    let csvContent = '';
    let filename = '';
    if (subTab === 'alerts') {
      const headers = ['alert_id', 'severity', 'triage_status', 'vector', 'stage', 'rule_or_model', 'confidence', 'actor_user', 'actor_ip', 'timestamp', 'linked_event_ids', 'reason'];
      const rows = filteredAlerts.map((a) => [
        a.alert_id,
        a.severity,
        a.triage_status,
        a.vector,
        a.stage,
        a.rule_or_model,
        a.confidence,
        a.actor_user,
        a.actor_ip,
        a.timestamp,
        a.linked_event_ids.join(';'),
        a.reason,
      ]);
      csvContent = [headers.join(','), ...rows.map((r) => r.map(escapeCell).join(','))].join('\n');
      filename = 'forensic-alerts-export.csv';
    } else {
      const headers = ['event_id', 'artifact_id', 'timestamp', 'source_type', 'actor_user', 'actor_ip', 'action', 'target_resource', 'bytes', 'summary'];
      const rows = filteredEvents.map((e) => [
        e.event_id,
        e.artifact_id,
        e.timestamp,
        e.source_type,
        e.actor_user,
        e.actor_ip,
        e.action,
        e.target_resource,
        e.payload.bytes ?? 0,
        e.payload.summary,
      ]);
      csvContent = [headers.join(','), ...rows.map((r) => r.map(escapeCell).join(','))].join('\n');
      filename = 'normalized-events-export.csv';
    }

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Segmented View Toggle + Filters */}
      <div className="flex flex-wrap items-center justify-between gap-4 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4">
        <div className="flex items-center gap-1 p-1 bg-[#F1F5F9] rounded-md">
          <button
            type="button"
            onClick={() => {
              setSubTab('alerts');
              onClearHighlight();
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
              subTab === 'alerts'
                ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                : 'text-[#64748B] hover:text-[#0F172A]'
            }`}
          >
            Explainable Alerts ({alerts.length})
          </button>
          <button
            type="button"
            onClick={() => setSubTab('events')}
            className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap ${
              subTab === 'events'
                ? 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                : 'text-[#64748B] hover:text-[#0F172A]'
            }`}
          >
            Unified Event Log ({events.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#64748B]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search user, IP, event ID, asset..."
              className="w-52 rounded-md border border-[#CBD5E1] bg-[#FFFFFF] pl-8 pr-3 py-1.5 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
            />
          </div>

          {subTab === 'alerts' ? (
            <>
              <select
                aria-label="Filter by threat vector"
                value={vectorFilter}
                onChange={(e) => setVectorFilter(e.target.value as ThreatVector | 'All')}
                className="rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="All">All Vectors</option>
                <option value="Confidential Information">Confidential Information</option>
                <option value="Suspicious Emails">Suspicious Emails</option>
                <option value="Unauthorised Access">Unauthorised Access</option>
                <option value="Internal Activities">Internal Activities</option>
              </select>

              <select
                aria-label="Filter by detection stage"
                value={stageFilter}
                onChange={(e) =>
                  setStageFilter(e.target.value as 'All' | 'Stage 1: Rule Engine' | 'Stage 2: ML/NLP Scorer')
                }
                className="rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="All">All Stages</option>
                <option value="Stage 1: Rule Engine">Stage 1: Rule Engine</option>
                <option value="Stage 2: ML/NLP Scorer">Stage 2: ML/NLP Scorer</option>
              </select>

              <select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as SeverityLevel | 'All')}
                className="rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="All">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>

              <select
                aria-label="Filter by triage status"
                value={triageFilter}
                onChange={(e) => setTriageFilter(e.target.value as AlertTriageStatus | 'All')}
                className="rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="All">All Triage States</option>
                {TRIAGE_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </>
          ) : (
            <select
              aria-label="Filter by source type"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value as SourceType | 'All')}
              className="rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-2.5 py-1.5 text-xs text-[#0F172A]"
            >
              <option value="All">All Log Sources</option>
              <option value="auth">Auth / VPN</option>
              <option value="file_activity">File / Internal Activity</option>
              <option value="network">Network / Proxy</option>
              <option value="email">Corporate Email</option>
            </select>
          )}

          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#0F172A] border border-[#CBD5E1] bg-[#F8FAFC] rounded-md hover:bg-[#F1F5F9] whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {subTab === 'alerts' ? (
        <div className="space-y-3">
          {filteredAlerts.length === 0 ? (
            <div className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] py-10 text-center text-sm text-[#64748B]">
              No alerts match the current filter criteria.
            </div>
          ) : (
            filteredAlerts.map((alt) => {
              const sevColor =
                alt.severity === 'Critical'
                  ? 'text-[#DC2626]'
                  : alt.severity === 'High'
                    ? 'text-[#D97706]'
                    : 'text-[#1D4ED8]';
              const isFalsePositive = alt.triage_status === 'False Positive';

              return (
                <article
                  key={alt.alert_id}
                  className={`border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4 space-y-3 transition-opacity ${
                    isFalsePositive ? 'opacity-65' : ''
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className={`font-semibold ${sevColor}`}>{alt.severity}</span>
                        <span className="text-[#94A3B8]">·</span>
                        <span className="font-mono text-[#475569]">{alt.alert_id}</span>
                        <span className="text-[#94A3B8]">·</span>
                        <span className="text-[#475569]">{alt.vector}</span>
                        <span className="text-[#94A3B8]">·</span>
                        <span className="text-[#64748B]">{alt.stage}</span>
                      </div>
                      <h3 className="font-display text-sm font-semibold text-[#0F172A]">
                        {alt.rule_or_model}
                      </h3>
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <div className="flex items-center gap-1 p-0.5 bg-[#F1F5F9] rounded-md">
                        {TRIAGE_OPTIONS.map((status) => {
                          const active = alt.triage_status === status;
                          return (
                            <button
                              key={status}
                              type="button"
                              onClick={() => void onTriageAlert(alt.alert_id, status)}
                              className={`px-2 py-1 text-[11px] font-medium rounded-sm transition-colors whitespace-nowrap ${
                                active
                                  ? status === 'Confirmed'
                                    ? 'bg-[#DC2626] text-[#FFFFFF]'
                                    : status === 'False Positive'
                                      ? 'bg-[#475569] text-[#FFFFFF]'
                                      : 'bg-[#FFFFFF] text-[#0F172A] shadow-xs'
                                  : 'text-[#64748B] hover:text-[#0F172A]'
                              }`}
                            >
                              {status}
                            </button>
                          );
                        })}
                      </div>

                      <div className="text-right text-xs">
                        <div className="font-mono font-semibold tabular-nums text-[#0F172A]">
                          Confidence {(alt.confidence * 100).toFixed(0)}%
                        </div>
                        <div className="font-mono tabular-nums text-[#64748B]">
                          {alt.timestamp.replace('T', ' ').replace('Z', ' UTC')}
                        </div>
                      </div>
                    </div>
                  </div>

                  <p className="text-sm text-[#334155]">{alt.reason}</p>

                  {/* Explainable Feature Attribution */}
                  <div className="grid grid-cols-1 gap-3 pt-2 border-t border-[#E2E8F0] md:grid-cols-2">
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-[#64748B]">
                        Explainable Feature Contributions
                      </div>
                      <div className="space-y-1">
                        {alt.feature_attributions.map((attr, idx) => (
                          <div key={idx} className="flex items-center justify-between text-xs">
                            <span className="text-[#475569]">{attr.signal}</span>
                            <span className="font-mono tabular-nums text-[#0F172A]">
                              +{attr.contribution.toFixed(2)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-col justify-between gap-2 md:items-end">
                      <div className="text-xs text-[#475569]">
                        Actor: <span className="font-mono font-medium text-[#0F172A]">{alt.actor_user}</span> · IP{' '}
                        <span className="font-mono">{alt.actor_ip}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="text-[#64748B]">Linked Evidence:</span>
                        {alt.linked_event_ids.map((eid) => (
                          <button
                            key={eid}
                            type="button"
                            onClick={() => jumpToEvent(eid)}
                            className="font-mono font-medium text-[#1D4ED8] hover:underline"
                          >
                            {eid}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                </article>
              );
            })
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div
            className={`${
              selectedEvent ? 'lg:col-span-8' : 'lg:col-span-12'
            } border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] font-medium text-[#64748B]">
                    <th className="py-2.5 px-3">Event ID</th>
                    <th className="py-2.5 px-3">Timestamp (UTC)</th>
                    <th className="py-2.5 px-3">Source</th>
                    <th className="py-2.5 px-3">Actor / IP</th>
                    <th className="py-2.5 px-3">Action</th>
                    <th className="py-2.5 px-3">Target Resource</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {filteredEvents.map((evt) => {
                    const isSelected = selectedEvent?.event_id === evt.event_id;
                    return (
                      <tr
                        key={evt.event_id}
                        onClick={() => setSelectedEvent(evt)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'
                        }`}
                      >
                        <td className="py-2.5 px-3 font-mono font-medium text-[#1D4ED8] whitespace-nowrap">
                          {evt.event_id}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-[#475569] whitespace-nowrap">
                          {evt.timestamp.replace('T', ' ').replace('Z', '')}
                        </td>
                        <td className="py-2.5 px-3 text-[#475569] whitespace-nowrap">{evt.source_type}</td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span className="font-mono text-[#0F172A]">{evt.actor_user}</span>
                          <span className="text-[#94A3B8]"> · </span>
                          <span className="font-mono text-[#64748B]">{evt.actor_ip}</span>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[#0F172A] whitespace-nowrap">{evt.action}</td>
                        <td className="py-2.5 px-3 text-[#334155] max-w-[240px] truncate">
                          {evt.target_resource}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {selectedEvent && (
            <aside className="lg:col-span-4 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-4 space-y-3 self-start">
              <div className="flex items-center justify-between pb-2 border-b border-[#E2E8F0]">
                <h3 className="font-mono text-sm font-semibold text-[#0F172A]">
                  {selectedEvent.event_id}
                </h3>
                <button
                  type="button"
                  onClick={() => setSelectedEvent(null)}
                  className="text-xs font-medium text-[#64748B] hover:text-[#0F172A]"
                >
                  Close
                </button>
              </div>
              <div className="space-y-1.5 text-xs text-[#475569]">
                <div>
                  <span className="font-medium text-[#0F172A]">Actor:</span>{' '}
                  <span className="font-mono">{selectedEvent.actor_user}</span> ({selectedEvent.actor_ip})
                </div>
                <div>
                  <span className="font-medium text-[#0F172A]">Artifact ID:</span>{' '}
                  <span className="font-mono">{selectedEvent.artifact_id}</span>
                </div>
                <div>
                  <span className="font-medium text-[#0F172A]">Summary:</span> {selectedEvent.payload.summary}
                </div>
              </div>
              <pre className="max-h-72 overflow-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[11px] text-[#0F172A]">
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
