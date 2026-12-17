/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useMemo, useState } from 'react';
import {
  DEFAULT_DETECTION_CONFIG,
  DetectionEngine,
  SAMPLE_TELEMETRY_EVENTS,
} from './engine';
import type { DetectionConfig, RiskLevel, TelemetryEvent } from './engine';
import { TopBar } from './components/TopBar';
import type { ActiveTab } from './components/TopBar';
import { SummaryMetrics } from './components/SummaryMetrics';
import { FilterToolbar } from './components/FilterToolbar';
import type { ActivityFilter, RiskFilter } from './components/FilterToolbar';
import { DetectionTable } from './components/DetectionTable';
import type { SortDirection, SortField } from './components/DetectionTable';
import { EventInspector } from './components/EventInspector';
import { RuleMatrixView } from './components/RuleMatrixView';
import { ModuleIntegrationView } from './components/ModuleIntegrationView';
import { EvaluateEventModal } from './components/EvaluateEventModal';

const RISK_ORDER: Record<RiskLevel, number> = {
  'High Risk': 3,
  'Medium Risk': 2,
  'Low Risk': 1,
};

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('feed');
  const [events, setEvents] = useState<TelemetryEvent[]>(SAMPLE_TELEMETRY_EVENTS);
  const [config, setConfig] = useState<DetectionConfig>(DEFAULT_DETECTION_CONFIG);

  const [riskFilter, setRiskFilter] = useState<RiskFilter>('ALL');
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortField, setSortField] = useState<SortField>('riskScore');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');

  const [selectedEventId, setSelectedEventId] = useState<string | null>('EVT-9012');
  const [isEvaluatorOpen, setIsEvaluatorOpen] = useState(false);

  const engine = useMemo(() => new DetectionEngine(config), [config]);

  const evaluatedResults = useMemo(() => engine.evaluateBatch(events), [engine, events]);

  const summary = useMemo(() => engine.summarize(evaluatedResults), [engine, evaluatedResults]);

  const filteredAndSortedResults = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();

    const filtered = evaluatedResults.filter((item) => {
      if (riskFilter !== 'ALL' && item.riskLevel !== riskFilter) {
        return false;
      }
      if (activityFilter !== 'ALL' && item.activityType !== activityFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [
        item.eventId,
        item.employeeId,
        item.employeeName ?? '',
        item.department ?? '',
        item.activityLabel,
        item.ipAddress,
        item.location ?? '',
        item.riskLevel,
        item.reason,
        item.timestamp,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    });

    const sorted = [...filtered].sort((a, b) => {
      let comparison = 0;
      if (sortField === 'riskScore') {
        comparison = a.riskScore - b.riskScore;
      } else if (sortField === 'riskLevel') {
        comparison = RISK_ORDER[a.riskLevel] - RISK_ORDER[b.riskLevel];
      } else if (sortField === 'employeeId') {
        comparison = a.employeeId.localeCompare(b.employeeId);
      } else {
        comparison = Date.parse(a.timestamp) - Date.parse(b.timestamp);
      }
      return sortDirection === 'asc' ? comparison : -comparison;
    });

    return sorted;
  }, [evaluatedResults, riskFilter, activityFilter, searchQuery, sortField, sortDirection]);

  const selectedResult = useMemo(
    () => evaluatedResults.find((item) => item.eventId === selectedEventId) ?? null,
    [evaluatedResults, selectedEventId]
  );

  const handleSortChange = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'employeeId' ? 'asc' : 'desc');
    }
  };

  const handleResetFilters = () => {
    setRiskFilter('ALL');
    setActivityFilter('ALL');
    setSearchQuery('');
  };

  const handleAddEvent = (newEvent: TelemetryEvent) => {
    setEvents((prev) => [newEvent, ...prev]);
    setSelectedEventId(newEvent.id);
    setActiveTab('feed');
    setRiskFilter('ALL');
    setActivityFilter('ALL');
    setSearchQuery('');
  };

  const handleExportCsv = () => {
    const headers = [
      'Event ID',
      'Employee ID',
      'Employee Name',
      'Activity Type',
      'Timestamp',
      'IP Address',
      'Risk Level',
      'Risk Score',
      'Reason for Detection',
    ];
    const rows = filteredAndSortedResults.map((r) => [
      r.eventId,
      r.employeeId,
      r.employeeName ?? '',
      r.activityLabel,
      r.timestamp,
      r.ipAddress,
      r.riskLevel,
      r.riskScore,
      r.reason,
    ]);
    const csvContent = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((row) => row.map(escapeCsvCell).join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'leaktrace-detection-report.csv';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  return (
    <div id="top" className="min-h-screen bg-[#0b1120] text-slate-100">
      <TopBar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onOpenEvaluator={() => setIsEvaluatorOpen(true)}
      />

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-2 border-b border-slate-800/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
              Detection &amp; Scoring Engine
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Rule-based corporate espionage investigation engine evaluating authentication, exfiltration, and insider behavior.
            </p>
          </div>
          <div className="font-mono text-xs text-slate-400 tabular-nums">
            Showing {filteredAndSortedResults.length} of {summary.totalEventsScanned} events
          </div>
        </div>

        <SummaryMetrics summary={summary} />

        {activeTab === 'feed' && (
          <div className="space-y-4">
            <FilterToolbar
              riskFilter={riskFilter}
              onRiskFilterChange={setRiskFilter}
              activityFilter={activityFilter}
              onActivityFilterChange={setActivityFilter}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
              summary={summary}
              onExportCsv={handleExportCsv}
              filteredCount={filteredAndSortedResults.length}
            />

            <div
              className={`grid grid-cols-1 gap-5 ${
                selectedResult ? 'xl:grid-cols-[minmax(0,1fr)_320px]' : ''
              }`}
            >
              <DetectionTable
                results={filteredAndSortedResults}
                selectedEventId={selectedEventId}
                onSelectEvent={(id) => setSelectedEventId(id)}
                sortField={sortField}
                sortDirection={sortDirection}
                onSortChange={handleSortChange}
                onResetFilters={handleResetFilters}
              />

              {selectedResult && (
                <EventInspector
                  result={selectedResult}
                  onClose={() => setSelectedEventId(null)}
                />
              )}
            </div>
          </div>
        )}

        {activeTab === 'rules' && (
          <RuleMatrixView config={config} onConfigChange={setConfig} />
        )}

        {activeTab === 'integration' && <ModuleIntegrationView config={config} />}
      </main>

      <EvaluateEventModal
        isOpen={isEvaluatorOpen}
        onClose={() => setIsEvaluatorOpen(false)}
        onSubmitEvent={handleAddEvent}
      />
    </div>
  );
}
