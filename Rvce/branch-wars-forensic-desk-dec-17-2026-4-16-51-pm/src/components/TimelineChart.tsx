import { useMemo, useState } from 'react';
import type { ForensicAlert, ForensicEvent } from '../types/forensics';

interface TimelineChartProps {
  events: ForensicEvent[];
  alerts: ForensicAlert[];
  onSelectHour?: (hourLabel: string) => void;
}

interface Bucket {
  key: string;
  label: string;
  normalCount: number;
  flaggedCount: number;
  events: ForensicEvent[];
}

export function TimelineChart({ events, alerts }: TimelineChartProps) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const flaggedEventIds = useMemo(() => {
    const set = new Set<string>();
    for (const alt of alerts) {
      for (const id of alt.linked_event_ids) set.add(id);
    }
    return set;
  }, [alerts]);

  const buckets = useMemo<Bucket[]>(() => {
    const map = new Map<string, Bucket>();
    for (const evt of events) {
      const dt = new Date(evt.timestamp);
      const valid = !Number.isNaN(dt.getTime());
      const key = valid ? evt.timestamp.slice(0, 13) : 'unknown';
      const label = valid ? `${evt.timestamp.slice(5, 10)} ${evt.timestamp.slice(11, 13)}:00` : 'Unknown';
      const existing = map.get(key) ?? {
        key,
        label,
        normalCount: 0,
        flaggedCount: 0,
        events: [],
      };
      if (flaggedEventIds.has(evt.event_id)) {
        existing.flaggedCount += 1;
      } else {
        existing.normalCount += 1;
      }
      existing.events.push(evt);
      map.set(key, existing);
    }
    return Array.from(map.values()).sort((a, b) => a.key.localeCompare(b.key));
  }, [events, flaggedEventIds]);

  const maxTotal = Math.max(
    1,
    ...buckets.map((b) => b.normalCount + b.flaggedCount)
  );

  const hoveredBucket = buckets.find((b) => b.key === hoveredKey) ?? null;

  if (buckets.length === 0) {
    return (
      <div className="flex h-52 items-center justify-center border border-dashed border-[#CBD5E1] rounded-lg text-sm text-[#64748B]">
        No normalized events available to plot timeline.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#64748B]">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#DC2626]" />
            Flagged / Correlated Events
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-[#94A3B8]" />
            Routine Baseline Events
          </span>
        </div>
        <div className="font-mono tabular-nums text-[#475569]">
          {hoveredBucket
            ? `${hoveredBucket.label} UTC · ${hoveredBucket.flaggedCount} flagged / ${hoveredBucket.normalCount} routine`
            : `${buckets.length} hourly windows · ${events.length} total events`}
        </div>
      </div>

      <div className="relative h-52 w-full overflow-x-auto border border-[#E2E8F0] rounded-lg bg-[#F8FAFC] px-4 pt-5 pb-3">
        <div className="flex h-full min-w-[460px] items-end gap-2">
          {buckets.map((bucket) => {
            const total = bucket.normalCount + bucket.flaggedCount;
            const totalPct = Math.max(6, Math.round((total / maxTotal) * 100));
            const flaggedPct = total > 0 ? Math.round((bucket.flaggedCount / total) * 100) : 0;
            const isHovered = hoveredKey === bucket.key;

            return (
              <button
                key={bucket.key}
                type="button"
                onMouseEnter={() => setHoveredKey(bucket.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onFocus={() => setHoveredKey(bucket.key)}
                className="group flex h-full flex-1 flex-col items-center justify-end gap-1.5 focus:outline-none"
                title={`${bucket.label} UTC: ${bucket.flaggedCount} flagged, ${bucket.normalCount} routine`}
              >
                <span className="font-mono text-[11px] tabular-nums text-[#64748B] opacity-80 group-hover:text-[#0F172A]">
                  {total}
                </span>
                <div className="flex w-full max-w-[34px] flex-1 items-end">
                  <div
                    className={`flex w-full flex-col overflow-hidden rounded-t-sm transition-opacity ${
                      isHovered ? 'ring-2 ring-[#1D4ED8]/40' : ''
                    }`}
                    style={{ height: `${totalPct}%` }}
                  >
                    {bucket.flaggedCount > 0 && (
                      <div
                        className="w-full bg-[#DC2626]"
                        style={{ height: `${flaggedPct}%` }}
                      />
                    )}
                    {bucket.normalCount > 0 && (
                      <div
                        className="w-full bg-[#94A3B8]"
                        style={{ height: `${100 - flaggedPct}%` }}
                      />
                    )}
                  </div>
                </div>
                <span className="w-full truncate text-center font-mono text-[10px] tabular-nums text-[#64748B]">
                  {bucket.label.slice(6)}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
