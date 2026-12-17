import React from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  ShieldAlert,
} from 'lucide-react';
import type { DetectionResult, RiskLevel } from '../engine';

export type SortField = 'timestamp' | 'riskScore' | 'employeeId' | 'riskLevel';
export type SortDirection = 'asc' | 'desc';

interface DetectionTableProps {
  results: DetectionResult[];
  selectedEventId: string | null;
  onSelectEvent: (eventId: string) => void;
  sortField: SortField;
  sortDirection: SortDirection;
  onSortChange: (field: SortField) => void;
  onResetFilters: () => void;
}

export function formatEventTimestamp(iso: string): string {
  const match = iso.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})([+-]\d{2}:\d{2}|Z)?/);
  if (match) {
    return `${match[1]} ${match[2]}`;
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

function renderRiskLabel(level: RiskLevel) {
  if (level === 'High Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400 whitespace-nowrap">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>High Risk</span>
      </span>
    );
  }
  if (level === 'Medium Risk') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>Medium Risk</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>Low Risk</span>
    </span>
  );
}

function getScoreBarColor(level: RiskLevel): string {
  if (level === 'High Risk') return 'bg-red-500';
  if (level === 'Medium Risk') return 'bg-amber-500';
  return 'bg-emerald-500';
}

export const DetectionTable: React.FC<DetectionTableProps> = ({
  results,
  selectedEventId,
  onSelectEvent,
  sortField,
  sortDirection,
  onSortChange,
  onResetFilters,
}) => {
  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />;
    }
    return sortDirection === 'asc' ? (
      <ArrowUp className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3.5 w-3.5 text-blue-400" aria-hidden="true" />
    );
  };

  if (results.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800 bg-[#111827] px-6 py-16 text-center">
        <p className="font-display text-base font-semibold text-slate-200">
          No matching telemetry events
        </p>
        <p className="mt-1.5 max-w-md text-sm text-slate-400">
          No events matched the selected risk-level filter, activity category, or search query.
        </p>
        <button
          type="button"
          onClick={onResetFilters}
          className="mt-5 rounded-lg border border-slate-700 bg-[#0b1120] px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          Reset Filters
        </button>
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#111827]">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[780px] border-collapse text-left">
          <thead>
            <tr className="border-b border-slate-800 bg-[#0d1424] text-xs font-medium text-slate-400">
              <th scope="col" className="px-3 py-3 whitespace-nowrap">
                <button
                  type="button"
                  onClick={() => onSortChange('employeeId')}
                  className="inline-flex items-center gap-1 text-left hover:text-slate-200 cursor-pointer"
                >
                  <span>Employee ID</span>
                  {renderSortIcon('employeeId')}
                </button>
              </th>
              <th scope="col" className="px-3 py-3 whitespace-nowrap">
                Activity Type
              </th>
              <th scope="col" className="px-3 py-3 whitespace-nowrap">
                <button
                  type="button"
                  onClick={() => onSortChange('timestamp')}
                  className="inline-flex items-center gap-1 text-left hover:text-slate-200 cursor-pointer"
                >
                  <span>Timestamp</span>
                  {renderSortIcon('timestamp')}
                </button>
              </th>
              <th scope="col" className="px-3 py-3 whitespace-nowrap">
                IP Address
              </th>
              <th scope="col" className="px-3 py-3 whitespace-nowrap">
                <button
                  type="button"
                  onClick={() => onSortChange('riskLevel')}
                  className="inline-flex items-center gap-1 text-left hover:text-slate-200 cursor-pointer"
                >
                  <span>Risk Level</span>
                  {renderSortIcon('riskLevel')}
                </button>
              </th>
              <th scope="col" className="px-3 py-3">
                Reason for Detection
              </th>
              <th scope="col" className="px-3 py-3 text-right whitespace-nowrap">
                <button
                  type="button"
                  onClick={() => onSortChange('riskScore')}
                  className="inline-flex items-center justify-end gap-1 hover:text-slate-200 cursor-pointer"
                >
                  <span>Risk Score</span>
                  {renderSortIcon('riskScore')}
                </button>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80 text-sm">
            {results.map((item) => {
              const isSelected = selectedEventId === item.eventId;
              return (
                <tr
                  key={item.eventId}
                  onClick={() => onSelectEvent(item.eventId)}
                  aria-selected={isSelected}
                  className={`transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-blue-950/35 hover:bg-blue-950/45'
                      : 'hover:bg-slate-800/45'
                  }`}
                >
                  <td className="px-3 py-3 align-top whitespace-nowrap">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectEvent(item.eventId);
                      }}
                      aria-label={`Inspect event ${item.eventId} for ${item.employeeId}`}
                      className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded cursor-pointer"
                    >
                      <div className="font-mono text-xs font-semibold text-slate-100 tabular-nums">
                        {item.employeeId}
                      </div>
                      {item.employeeName && (
                        <div className="mt-0.5 max-w-[130px] truncate text-[11px] text-slate-400">
                          {item.employeeName}
                        </div>
                      )}
                    </button>
                  </td>

                  <td className="px-3 py-3 align-top whitespace-nowrap">
                    <div className="text-xs font-medium text-slate-200">
                      {item.activityLabel}
                    </div>
                    {item.rawEvent.resource && (
                      <div className="mt-0.5 max-w-[140px] truncate font-mono text-[11px] text-slate-400">
                        {item.rawEvent.resource}
                      </div>
                    )}
                  </td>

                  <td className="px-3 py-3 align-top whitespace-nowrap">
                    <div className="font-mono text-xs text-slate-300 tabular-nums">
                      {formatEventTimestamp(item.timestamp)}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums">
                      {item.eventId}
                    </div>
                  </td>

                  <td className="px-3 py-3 align-top whitespace-nowrap">
                    <div className="font-mono text-xs text-slate-300 tabular-nums">
                      {item.ipAddress}
                    </div>
                    {item.location && (
                      <div className="mt-0.5 max-w-[125px] truncate text-[11px] text-slate-400">
                        {item.location}
                      </div>
                    )}
                  </td>

                  <td className="px-3 py-3 align-top whitespace-nowrap">
                    {renderRiskLabel(item.riskLevel)}
                  </td>

                  <td className="px-3 py-3 align-top min-w-[200px] max-w-[300px]">
                    <p className="text-xs leading-relaxed text-slate-300">
                      {item.reason}
                    </p>
                  </td>

                  <td className="px-3 py-3 align-top text-right whitespace-nowrap">
                    <div className="inline-flex flex-col items-end gap-1.5">
                      <span className="font-mono text-xs font-semibold text-slate-100 tabular-nums">
                        {item.riskScore}
                        <span className="text-slate-500 font-normal"> / 100</span>
                      </span>
                      <div
                        aria-hidden="true"
                        className="h-1 w-14 overflow-hidden rounded-full bg-slate-800"
                      >
                        <div
                          className={`h-full ${getScoreBarColor(item.riskLevel)}`}
                          style={{ width: `${item.riskScore}%` }}
                        />
                      </div>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
