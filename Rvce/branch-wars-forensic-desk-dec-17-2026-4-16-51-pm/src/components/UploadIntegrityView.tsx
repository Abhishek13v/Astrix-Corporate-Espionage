import { useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, FileUp, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import type { EvidenceArtifact, SourceType } from '../types/forensics';

interface UploadIntegrityViewProps {
  artifacts: EvidenceArtifact[];
  onIngestArtifact: (payload: {
    filename: string;
    content: string;
    sourceHint: SourceType | 'mixed';
  }) => Promise<void>;
  onVerifyArtifact: (artifactId: string) => Promise<boolean>;
  onTamperTest: (artifactId: string) => Promise<boolean>;
  onRestoreArtifact: (artifactId: string) => Promise<boolean>;
  onLoadSample: () => Promise<void>;
  onResetCase: () => Promise<void>;
}

const THREAT_SCENARIO_PRESETS: Array<{
  id: string;
  label: string;
  filename: string;
  sourceHint: SourceType;
  content: string;
}> = [
  {
    id: 'usb_staging',
    label: 'USB Staging + Audit Clear',
    filename: 'live_usb_staging_event.csv',
    sourceHint: 'file_activity',
    content: [
      'event_id,timestamp,actor_user,actor_ip,source_type,target_resource,action,bytes,device_id,summary',
      'LIVE-901,2026-12-17T02:25:00Z,r.howard,185.220.101.44,file_activity,Q4_Client_Pricing_Matrix.zip,USB_COPY,21500000,DM-MBP-009,Copied confidential Q4 pricing bundle to external USB device',
      'LIVE-902,2026-12-17T02:27:10Z,r.howard,185.220.101.44,file_activity,/var/log/dm-usb.log,CLEAR_LOG,0,DM-MBP-009,Cleared removable media transfer log',
    ].join('\n'),
  },
  {
    id: 'phish_lure',
    label: 'Lookalike Payroll Phishing',
    filename: 'covert_email_tip.eml',
    sourceHint: 'email',
    content: `From: payroll-admin@dunder-miff1in.com
To: p.beesly@dundermifflin.local
Subject: URGENT: Verify payroll credentials immediately
Date: 2026-12-17T02:30:00Z

Your payroll password expires today. Verify credentials immediately and keep this quiet.`,
  },
  {
    id: 'cloud_exfil',
    label: 'External Cloud Egress',
    filename: 'live_proxy_egress.jsonl',
    sourceHint: 'network',
    content: JSON.stringify({
      event_id: 'LIVE-903',
      timestamp: '2026-12-17T02:35:00Z',
      actor_user: 'a.bernard',
      actor_ip: '198.51.100.77',
      source_type: 'network',
      target_resource: 'transfer.sh/stamford-client-roster.zip',
      action: 'EXTERNAL_UPLOAD',
      bytes: 16400000,
      device_id: 'DM-LT-312',
      summary: 'Outbound TLS upload of client_roster archive to external drop endpoint',
    }),
  },
];

export function UploadIntegrityView({
  artifacts,
  onIngestArtifact,
  onVerifyArtifact,
  onTamperTest,
  onRestoreArtifact,
  onLoadSample,
  onResetCase,
}: UploadIntegrityViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [filename, setFilename] = useState('custom_forensic_log.csv');
  const [sourceHint, setSourceHint] = useState<SourceType | 'mixed'>('mixed');
  const [rawContent, setRawContent] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [selectedArtifact, setSelectedArtifact] = useState<EvidenceArtifact | null>(null);

  const handleFilesSelected = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setIsSubmitting(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      for (const file of Array.from(files)) {
        const text = await file.text();
        await onIngestArtifact({
          filename: file.name,
          content: text,
          sourceHint,
        });
      }
      setStatusMessage(`Ingested and SHA-256 hashed ${files.length} artifact(s).`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to ingest uploaded file.');
    } finally {
      setIsSubmitting(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handlePasteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawContent.trim()) {
      setErrorMessage('Paste raw CSV, JSON, JSONL, EML, or syslog lines before ingesting.');
      return;
    }
    setIsSubmitting(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      await onIngestArtifact({
        filename: filename.trim() || 'pasted_artifact.log',
        content: rawContent,
        sourceHint,
      });
      setStatusMessage(`Ingested ${filename} into read-only forensic storage and ran detection.`);
      setRawContent('');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to ingest pasted content.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleVerify = async (artifactId: string) => {
    setVerifyingId(artifactId);
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const ok = await onVerifyArtifact(artifactId);
      setStatusMessage(
        ok
          ? `Artifact ${artifactId} passed live SHA-256 disk hash verification.`
          : `Integrity mismatch detected for ${artifactId}.`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleTamper = async (artifactId: string) => {
    setVerifyingId(artifactId);
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const ok = await onTamperTest(artifactId);
      setStatusMessage(
        ok
          ? `Artifact ${artifactId} remains intact.`
          : `Tamper simulation detected on ${artifactId}: SHA-256 disk hash mismatch flagged (SDG 16).`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Tamper simulation failed.');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleRestore = async (artifactId: string) => {
    setVerifyingId(artifactId);
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const ok = await onRestoreArtifact(artifactId);
      setStatusMessage(
        ok
          ? `Restored sealed read-only copy of ${artifactId}; SHA-256 integrity verified.`
          : `Failed to verify restored copy of ${artifactId}.`
      );
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Restore failed.');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleInjectPreset = async (presetId: string) => {
    const preset = THREAT_SCENARIO_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setIsSubmitting(true);
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      await onIngestArtifact({
        filename: preset.filename,
        content: preset.content,
        sourceHint: preset.sourceHint,
      });
      setStatusMessage(`Injected "${preset.label}" (${preset.filename}) and re-scored pipeline.`);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Failed to inject scenario.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Upload & Raw Log Intake */}
        <section className="lg:col-span-7 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-[#0F172A]">
                Evidence Ingestion & Hashing
              </h2>
              <p className="text-xs text-[#64748B]">
                Every uploaded artifact receives an immediate SHA-256 digest and read-only copy before normalization.
              </p>
            </div>
            <button
              type="button"
              onClick={onResetCase}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#DC2626] border border-[#FECACA] rounded-md hover:bg-[#FEF2F2] whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Workspace
            </button>
          </div>

          {/* Live Scenario Simulator Bar */}
          <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 space-y-2">
            <div className="text-xs font-medium text-[#0F172A]">
              Live Threat Scenario Injector (Ingest & Re-Score Pipeline)
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {THREAT_SCENARIO_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  disabled={isSubmitting}
                  onClick={() => void handleInjectPreset(preset.id)}
                  className="px-2.5 py-1.5 text-xs font-medium text-[#1D4ED8] border border-[#BFDBFE] bg-[#FFFFFF] rounded-md hover:bg-[#EFF6FF] disabled:opacity-50 whitespace-nowrap"
                >
                  + {preset.label}
                </button>
              ))}
            </div>
          </div>

          {/* Drag & Drop File Intake */}
          <div
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              void handleFilesSelected(e.dataTransfer.files);
            }}
            className="flex flex-col items-center justify-center border border-dashed border-[#CBD5E1] rounded-lg bg-[#F8FAFC] px-6 py-7 text-center"
          >
            <FileUp className="h-7 w-7 text-[#475569]" />
            <p className="mt-2 text-sm font-medium text-[#0F172A]">
              Drop raw case logs here, or select files from disk
            </p>
            <p className="mt-1 text-xs text-[#64748B]">
              Supports CSV, JSON, JSONL, EML, and line-delimited auth, proxy, or file audit logs
            </p>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".csv,.json,.jsonl,.eml,.txt,.log"
              onChange={(e) => void handleFilesSelected(e.target.files)}
              className="hidden"
            />
            <button
              type="button"
              disabled={isSubmitting}
              onClick={() => fileInputRef.current?.click()}
              className="mt-4 px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#0F172A] rounded-md hover:bg-[#1E293B] disabled:opacity-50 whitespace-nowrap"
            >
              {isSubmitting ? 'Hashing & Ingesting...' : 'Select Log Artifacts'}
            </button>
          </div>

          {/* Paste Raw Log Form */}
          <form onSubmit={handlePasteSubmit} className="space-y-3 pt-2 border-t border-[#E2E8F0]">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-xs font-medium text-[#475569]">Artifact Filename</span>
                <input
                  type="text"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-1.5 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-xs font-medium text-[#475569]">Source Vector Hint</span>
                <select
                  value={sourceHint}
                  onChange={(e) => setSourceHint(e.target.value as SourceType | 'mixed')}
                  className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] px-3 py-1.5 text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
                >
                  <option value="mixed">Auto-Detect from Content</option>
                  <option value="email">Suspicious Emails (.eml / JSON)</option>
                  <option value="auth">Auth & VPN Logs</option>
                  <option value="network">Network & Proxy Flows</option>
                  <option value="file_activity">File & Internal Activity</option>
                </select>
              </label>
            </div>

            <label className="block space-y-1">
              <span className="text-xs font-medium text-[#475569]">Paste Raw Artifact Content</span>
              <textarea
                rows={4}
                value={rawContent}
                onChange={(e) => setRawContent(e.target.value)}
                placeholder="Paste CSV rows, JSON/JSONL events, or raw EML headers and body..."
                className="w-full rounded-md border border-[#CBD5E1] bg-[#FFFFFF] p-3 font-mono text-xs text-[#0F172A] focus:border-[#1D4ED8] focus:outline-none"
              />
            </label>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs">
                {statusMessage && <span className="text-[#15803D] font-medium">{statusMessage}</span>}
                {errorMessage && <span className="text-[#DC2626] font-medium">{errorMessage}</span>}
              </div>
              <button
                type="submit"
                disabled={isSubmitting}
                className="px-4 py-2 text-xs font-medium text-[#FFFFFF] bg-[#1D4ED8] rounded-md hover:bg-[#1E40AF] disabled:opacity-50 whitespace-nowrap"
              >
                Ingest & Analyze Artifact
              </button>
            </div>
          </form>
        </section>

        {/* Artifact Inspector / Schema Reference */}
        <section className="lg:col-span-5 border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              {selectedArtifact ? `Preview: ${selectedArtifact.filename}` : 'Unified Forensic Event Schema'}
            </h2>
            {selectedArtifact ? (
              <div className="space-y-3">
                <div className="text-xs text-[#475569] space-y-1">
                  <div>
                    <span className="font-medium text-[#0F172A]">Artifact ID:</span>{' '}
                    <span className="font-mono">{selectedArtifact.artifact_id}</span>
                  </div>
                  <div className="break-all">
                    <span className="font-medium text-[#0F172A]">SHA-256:</span>{' '}
                    <span className="font-mono text-[11px]">{selectedArtifact.sha256}</span>
                  </div>
                  <div>
                    <span className="font-medium text-[#0F172A]">Read-Only Copy:</span>{' '}
                    <span className="font-mono text-[11px]">{selectedArtifact.read_only_path}</span>
                  </div>
                </div>
                <pre className="max-h-60 overflow-auto rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[11px] leading-relaxed text-[#0F172A]">
                  {selectedArtifact.raw_content_preview}
                </pre>
                <button
                  type="button"
                  onClick={() => setSelectedArtifact(null)}
                  className="text-xs font-medium text-[#1D4ED8] hover:underline"
                >
                  Back to schema specification
                </button>
              </div>
            ) : (
              <div className="space-y-3 text-xs text-[#475569]">
                <p>
                  All heterogeneous sources are normalized at intake into a single tamper-evident event schema while preserving the original raw bytes in read-only storage.
                </p>
                <pre className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[11px] leading-relaxed text-[#0F172A]">
{`{
  "event_id": "FILE-105",
  "timestamp": "2026-12-16T23:24:15Z",
  "actor_user": "r.howard",
  "actor_ip": "185.220.101.44",
  "source_type": "file_activity",
  "target_resource": "Q4_Client_Pricing_Matrix.xlsx",
  "action": "BULK_EXPORT",
  "payload": { "bytes": 18400000 },
  "risk_flags": ["OFF_HOURS", "CONFIDENTIAL"]
}`}
                </pre>
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-[#E2E8F0] flex items-center justify-between">
            <span className="text-xs text-[#64748B]">Need the baseline scenario?</span>
            <button
              type="button"
              onClick={onLoadSample}
              className="text-xs font-medium text-[#1D4ED8] hover:underline"
            >
              Reload Branch Wars Dataset
            </button>
          </div>
        </section>
      </div>

      {/* Chain of Custody Manifest Table */}
      <section className="border border-[#E2E8F0] rounded-lg bg-[#FFFFFF] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#E2E8F0]">
          <div>
            <h2 className="font-display text-base font-semibold text-[#0F172A]">
              Chain of Custody Manifest (SHA-256)
            </h2>
            <p className="text-xs text-[#64748B]">
              Tamper-evident manifest persisted to <span className="font-mono">hashes.json</span> with live disk verification
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-[#475569]">
            {artifacts.length} artifacts stored read-only
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-xs font-medium text-[#64748B]">
                <th className="py-2.5 px-4">Artifact</th>
                <th className="py-2.5 px-4">Source Type</th>
                <th className="py-2.5 px-4 text-right">Events</th>
                <th className="py-2.5 px-4 text-right">Size</th>
                <th className="py-2.5 px-4">SHA-256 Digest</th>
                <th className="py-2.5 px-4">Integrity</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {artifacts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-sm text-[#64748B]">
                    No evidence artifacts in workspace. Upload logs above or reload the Branch Wars dataset.
                  </td>
                </tr>
              ) : (
                artifacts.map((art) => (
                  <tr key={art.artifact_id} className="hover:bg-[#F8FAFC]">
                    <td className="py-3 px-4">
                      <button
                        type="button"
                        onClick={() => setSelectedArtifact(art)}
                        className="text-left font-medium text-[#0F172A] hover:text-[#1D4ED8] hover:underline"
                      >
                        {art.filename}
                      </button>
                      <div className="font-mono text-[11px] text-[#64748B]">{art.artifact_id}</div>
                    </td>
                    <td className="py-3 px-4 text-xs text-[#475569]">{art.source_type}</td>
                    <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-[#0F172A]">
                      {art.normalized_event_count}
                    </td>
                    <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-[#64748B]">
                      {(art.size_bytes / 1024).toFixed(1)} KB
                    </td>
                    <td className="py-3 px-4 font-mono text-xs text-[#475569]">
                      <span title={art.sha256}>{art.sha256.slice(0, 16)}…{art.sha256.slice(-8)}</span>
                    </td>
                    <td className="py-3 px-4 text-xs">
                      <span
                        className={`inline-flex items-center gap-1 font-medium ${
                          art.verified ? 'text-[#15803D]' : 'text-[#DC2626]'
                        }`}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {art.verified ? 'Verified' : 'Hash Mismatch'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          disabled={verifyingId === art.artifact_id}
                          onClick={() => void handleVerify(art.artifact_id)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:underline"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Verify
                        </button>
                        {art.verified ? (
                          <button
                            type="button"
                            disabled={verifyingId === art.artifact_id}
                            onClick={() => void handleTamper(art.artifact_id)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[#D97706] hover:underline"
                          >
                            <AlertTriangle className="h-3.5 w-3.5" />
                            Simulate Tamper
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={verifyingId === art.artifact_id}
                            onClick={() => void handleRestore(art.artifact_id)}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[#15803D] hover:underline"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            Restore Seal
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
