import React from 'react';
import { Download, Search, X } from 'lucide-react';
import type { ActivityType, EngineSummary, RiskLevel } from '../engine';
import { ACTIVITY_LABELS } from '../engine';

export type RiskFilter = 'ALL' | RiskLevel;
export type ActivityFilter = 'ALL' | ActivityType;

interface FilterToolbarProps {
  riskFilter: RiskFilter;
  onRiskFilterChange: (value: RiskFilter) => void;
  activityFilter: ActivityFilter;
  onActivityFilterChange: (value: ActivityFilter) => void;
  searchQuery: string;
  onSearchQueryChange: (value: string) => void;
  summary: EngineSummary;
  onExportCsv: () => void;
  filteredCount: number;
}

export const FilterToolbar: React.FC<FilterToolbarProps> = ({
  riskFilter,
  onRiskFilterChange,
  activityFilter,
  onActivityFilterChange,
  searchQuery,
  onSearchQueryChange,
  summary,
  onExportCsv,
  filteredCount,
}) => {
  const riskOptions: { value: RiskFilter; label: string; count: number }[] = [
    { value: 'ALL', label: 'All Events', count: summary.totalEventsScanned },
    { value: 'High Risk', label: 'High Risk', count: summary.highRiskCount },
    { value: 'Medium Risk', label: 'Medium Risk', count: summary.mediumRiskCount },
    { value: 'Low Risk', label: 'Low Risk', count: summary.lowRiskCount },
  ];

  return (
    <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-[#111827] p-4 lg:flex-row lg:items-center lg:justify-between">
      <div
        role="group"
        aria-label="Filter by risk level"
        className="flex flex-wrap items-center gap-1 rounded-lg bg-[#0b1120] p-1 border border-slate-800/80"
      >
        {riskOptions.map((option) => {
          const active = riskFilter === option.value;
          return (
            <button
              key={option.value}
              type="button"
              onClick={() => onRiskFilterChange(option.value)}
              aria-pressed={active}
              className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                active
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>{option.label}</span>
              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                {option.count}
              </span>
            </button>
          );
        })}
      </div>

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="relative flex-1 sm:w-72">
          <label htmlFor="detection-search" className="sr-only">
            Search incidents by employee ID, IP address, activity type, or reason
          </label>
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="detection-search"
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchQueryChange(e.target.value)}
            placeholder="Search Employee ID, IP, reason..."
            className="h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] pl-9 pr-8 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchQueryChange('')}
              aria-label="Clear search query"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="sm:w-52">
          <label htmlFor="activity-type-filter" className="sr-only">
            Filter by activity type
          </label>
          <select
            id="activity-type-filter"
            value={activityFilter}
            onChange={(e) => onActivityFilterChange(e.target.value as ActivityFilter)}
            className="h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 text-sm text-slate-200 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500 cursor-pointer"
          >
            <option value="ALL">All Activity Types</option>
            {(Object.keys(ACTIVITY_LABELS) as ActivityType[]).map((type) => (
              <option key={type} value={type}>
                {ACTIVITY_LABELS[type]}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={onExportCsv}
          disabled={filteredCount === 0}
          className="inline-flex h-10 items-center justify-center gap-2 rounded-lg border border-slate-700 bg-[#0b1120] px-4 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <Download className="h-4 w-4 text-slate-400" aria-hidden="true" />
          <span>Export CSV</span>
        </button>
      </div>
    </div>
  );
};
