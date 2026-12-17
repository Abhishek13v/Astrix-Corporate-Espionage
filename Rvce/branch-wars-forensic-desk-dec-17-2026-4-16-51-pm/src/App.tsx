import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileText,
  FolderUp,
  LayoutDashboard,
  Menu,
  Network,
  RotateCcw,
  ShieldAlert,
  X,
} from 'lucide-react';
import { AlertsEventsView } from './components/AlertsEventsView';
import { OverviewView } from './components/OverviewView';
import { ReportsSdgView } from './components/ReportsSdgView';
import { SuspectsGraphView } from './components/SuspectsGraphView';
import { UploadIntegrityView } from './components/UploadIntegrityView';
import { VectorIntelligenceView } from './components/VectorIntelligenceView';
import type {
  AlertTriageStatus,
  CaseWorkspaceSnapshot,
  DetectionPolicyConfig,
  SourceType,
  SuspectDisposition,
} from './types/forensics';

type NavTab = 'overview' | 'vectors' | 'upload' | 'suspects' | 'alerts' | 'reports';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'vectors', label: 'Vector Intelligence', icon: ShieldAlert },
  { id: 'upload', label: 'Evidence & Integrity', icon: FolderUp },
  { id: 'suspects', label: 'Suspects & Graph', icon: Network },
  { id: 'alerts', label: 'Alerts & Events', icon: Activity },
  { id: 'reports', label: 'Reports & SDG Audit', icon: FileText },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [caseData, setCaseData] = useState<CaseWorkspaceSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedSuspectUser, setSelectedSuspectUser] = useState<string | null>(null);
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const fetchCase = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/case');
      if (!res.ok) throw new Error('Unable to load forensic workspace.');
      const json = (await res.json()) as CaseWorkspaceSnapshot;
      setCaseData(json);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to connect to forensic backend.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchCase();
  }, [fetchCase]);

  const handleLoadSample = async (caseId?: string) => {
    setError(null);
    try {
      const res = await fetch('/api/cases/load-sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ caseId }),
      });
      if (!res.ok) throw new Error('Failed to load sample case.');
      const json = (await res.json()) as CaseWorkspaceSnapshot;
      setCaseData(json);
      setSelectedSuspectUser(json.suspects[0]?.actor_user ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sample load failed.');
    }
  };

  const handleResetCase = async () => {
    setError(null);
    try {
      const res = await fetch('/api/cases/reset', { method: 'POST' });
      if (!res.ok) throw new Error('Failed to reset workspace.');
      const json = (await res.json()) as CaseWorkspaceSnapshot;
      setCaseData(json);
      setSelectedSuspectUser(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reset failed.');
    }
  };

  const handleUpdatePolicy = async (patch: Partial<DetectionPolicyConfig>) => {
    setError(null);
    const res = await fetch('/api/policy', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (!res.ok) throw new Error('Failed to update detection policy.');
    const json = (await res.json()) as CaseWorkspaceSnapshot;
    setCaseData(json);
  };

  const handleTriageAlert = async (alertId: string, status: AlertTriageStatus, note?: string) => {
    setError(null);
    const res = await fetch(`/api/alerts/${encodeURIComponent(alertId)}/triage`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status, note }),
    });
    if (!res.ok) throw new Error('Failed to update alert triage.');
    const json = (await res.json()) as CaseWorkspaceSnapshot;
    setCaseData(json);
  };

  const handleUpdateDisposition = async (actorUser: string, disposition: SuspectDisposition) => {
    setError(null);
    const res = await fetch(`/api/suspects/${encodeURIComponent(actorUser)}/disposition`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ disposition }),
    });
    if (!res.ok) throw new Error('Failed to update suspect disposition.');
    const json = (await res.json()) as CaseWorkspaceSnapshot;
    setCaseData(json);
  };

  const handleIngestArtifact = async (payload: {
    filename: string;
    content: string;
    sourceHint: SourceType | 'mixed';
  }) => {
    const res = await fetch('/api/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const body = (await res.json()) as { snapshot?: CaseWorkspaceSnapshot; error?: string };
    if (!res.ok || !body.snapshot) {
      throw new Error(body.error ?? 'Artifact ingestion failed.');
    }
    setCaseData(body.snapshot);
  };

  const handleVerifyArtifact = async (artifactId: string) => {
    const res = await fetch(`/api/artifacts/${encodeURIComponent(artifactId)}/verify`, {
      method: 'POST',
    });
    const body = (await res.json()) as {
      verified?: boolean;
      snapshot?: CaseWorkspaceSnapshot;
      error?: string;
    };
    if (!res.ok || !body.snapshot) {
      throw new Error(body.error ?? 'SHA-256 verification failed.');
    }
    setCaseData(body.snapshot);
    return Boolean(body.verified);
  };

  const handleTamperTest = async (artifactId: string) => {
    const res = await fetch(`/api/artifacts/${encodeURIComponent(artifactId)}/tamper-test`, {
      method: 'POST',
    });
    const body = (await res.json()) as {
      verified?: boolean;
      snapshot?: CaseWorkspaceSnapshot;
      error?: string;
    };
    if (!res.ok || !body.snapshot) {
      throw new Error(body.error ?? 'Tamper simulation failed.');
    }
    setCaseData(body.snapshot);
    return Boolean(body.verified);
  };

  const handleRestoreArtifact = async (artifactId: string) => {
    const res = await fetch(`/api/artifacts/${encodeURIComponent(artifactId)}/restore`, {
      method: 'POST',
    });
    const body = (await res.json()) as {
      verified?: boolean;
      snapshot?: CaseWorkspaceSnapshot;
      error?: string;
    };
    if (!res.ok || !body.snapshot) {
      throw new Error(body.error ?? 'Restore failed.');
    }
    setCaseData(body.snapshot);
    return Boolean(body.verified);
  };

  const handleSaveSuspectNote = async (actorUser: string, note: string) => {
    setError(null);
    const res = await fetch(`/api/suspects/${encodeURIComponent(actorUser)}/note`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
    if (!res.ok) throw new Error('Failed to save investigator note.');
    const json = (await res.json()) as CaseWorkspaceSnapshot;
    setCaseData(json);
  };

  const handleExportReport = (format: 'markdown' | 'json') => {
    const link = document.createElement('a');
    link.href = `/api/reports/export?format=${format}`;
    link.download =
      format === 'json'
        ? 'branch-wars-forensic-report.json'
        : 'branch-wars-forensic-report.md';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(() => {
      void fetchCase();
    }, 350);
  };

  const activeNavItem = NAV_ITEMS.find((i) => i.id === activeTab) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-[248px] lg:shrink-0 lg:flex-col border-r border-[#E2E8F0] bg-[#FFFFFF]">
        <div className="h-14 px-5 flex items-center border-b border-[#E2E8F0]">
          <span className="font-display text-sm font-bold tracking-tight text-[#0F172A] whitespace-nowrap">
            Branch Wars Forensics
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  if (item.id !== 'alerts') setHighlightedEventId(null);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-[#EFF6FF] text-[#1D4ED8]'
                    : 'text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-[#E2E8F0] space-y-2 text-xs">
          <div className="font-medium text-[#0F172A]">
            {caseData?.case_id ?? 'CASE-BW-2026-01'}
          </div>
          <div className="text-[#64748B] leading-relaxed">
            {caseData?.case_title ?? 'Scranton & Stamford Investigation'}
          </div>
          {caseData && (
            <div className="pt-1 font-mono text-[11px] tabular-nums text-[#475569]">
              {caseData.artifacts.length} artifacts · {caseData.events.length} events · {caseData.alerts.length} alerts
            </div>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#0F172A]/40"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-50 w-64 bg-[#FFFFFF] border-r border-[#E2E8F0] flex flex-col">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[#E2E8F0]">
              <span className="font-display text-sm font-bold text-[#0F172A]">
                Branch Wars Forensics
              </span>
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-[#64748B] hover:text-[#0F172A]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-xs font-medium ${
                      isActive ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-[#475569]'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1–2 primary actions on right */}
        <header className="h-14 px-4 sm:px-6 border-b border-[#E2E8F0] bg-[#FFFFFF] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-[#E2E8F0] text-[#475569]"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-[#64748B] truncate">
              <span className="hidden sm:inline">Cases</span>
              <span className="hidden sm:inline">/</span>
              <span className="hidden sm:inline font-mono">{caseData?.case_id ?? 'CASE-BW-2026-01'}</span>
              <span className="hidden sm:inline">/</span>
              <span className="font-semibold text-[#0F172A] truncate">
                {activeNavItem.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleLoadSample(caseData?.case_id)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#0F172A] border border-[#CBD5E1] bg-[#FFFFFF] rounded-md hover:bg-[#F8FAFC] whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Reload Case</span>
              <span className="sm:hidden">Reload</span>
            </button>
            <button
              type="button"
              onClick={() => handleExportReport('markdown')}
              className="px-3.5 py-1.5 text-xs font-medium text-[#FFFFFF] bg-[#0F172A] rounded-md hover:bg-[#1E293B] whitespace-nowrap shrink-0"
            >
              Export Report
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1280px] w-full mx-auto">
          {error && (
            <div className="mb-5 border border-[#FECACA] bg-[#FEF2F2] rounded-lg px-4 py-3 text-xs text-[#DC2626] flex items-center justify-between">
              <span>{error}</span>
              <button
                type="button"
                onClick={() => void fetchCase()}
                className="font-medium underline"
              >
                Retry
              </button>
            </div>
          )}

          {loading || !caseData ? (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                {[1, 2, 3, 4].map((i) => (
                  <div key={i} className="h-24 animate-pulse rounded-lg border border-[#E2E8F0] bg-[#FFFFFF]" />
                ))}
              </div>
              <div className="h-72 animate-pulse rounded-lg border border-[#E2E8F0] bg-[#FFFFFF]" />
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  data={caseData}
                  onInspectSuspect={(actorUser) => {
                    setSelectedSuspectUser(actorUser);
                    setActiveTab('suspects');
                  }}
                  onSwitchCase={(caseId) => handleLoadSample(caseId)}
                  onNavigate={(tab) => setActiveTab(tab)}
                />
              )}

              {activeTab === 'vectors' && (
                <VectorIntelligenceView
                  data={caseData}
                  onUpdatePolicy={handleUpdatePolicy}
                  onJumpToEvent={(eventId) => {
                    setHighlightedEventId(eventId);
                    setActiveTab('alerts');
                  }}
                  onInspectSuspect={(actorUser) => {
                    setSelectedSuspectUser(actorUser);
                    setActiveTab('suspects');
                  }}
                />
              )}

              {activeTab === 'upload' && (
                <UploadIntegrityView
                  artifacts={caseData.artifacts}
                  onIngestArtifact={handleIngestArtifact}
                  onVerifyArtifact={handleVerifyArtifact}
                  onTamperTest={handleTamperTest}
                  onRestoreArtifact={handleRestoreArtifact}
                  onLoadSample={() => handleLoadSample(caseData.case_id)}
                  onResetCase={handleResetCase}
                />
              )}

              {activeTab === 'suspects' && (
                <SuspectsGraphView
                  data={caseData}
                  selectedSuspectUser={selectedSuspectUser}
                  onSelectSuspect={(actorUser) => setSelectedSuspectUser(actorUser)}
                  onUpdateDisposition={handleUpdateDisposition}
                  onSaveNote={handleSaveSuspectNote}
                  onJumpToEvent={(eventId) => {
                    setHighlightedEventId(eventId);
                    setActiveTab('alerts');
                  }}
                />
              )}

              {activeTab === 'alerts' && (
                <AlertsEventsView
                  alerts={caseData.alerts}
                  events={caseData.events}
                  highlightedEventId={highlightedEventId}
                  onTriageAlert={handleTriageAlert}
                  onClearHighlight={() => setHighlightedEventId(null)}
                />
              )}

              {activeTab === 'reports' && (
                <ReportsSdgView
                  data={caseData}
                  onUpdatePolicy={handleUpdatePolicy}
                  onExportReport={handleExportReport}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
