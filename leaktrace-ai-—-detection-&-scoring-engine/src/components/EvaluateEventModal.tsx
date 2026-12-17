import React, { useState } from 'react';
import { X } from 'lucide-react';
import type { ActivityType, DataClassification, TelemetryEvent } from '../engine';
import { ACTIVITY_LABELS } from '../engine';

interface EvaluateEventModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSubmitEvent: (event: TelemetryEvent) => void;
}

interface EventFormState {
  employeeId: string;
  employeeName: string;
  department: string;
  activityType: ActivityType;
  timestamp: string;
  ipAddress: string;
  location: string;
  resource: string;
  failedAttemptCount: string;
  fileCount: string;
  dataVolumeMb: string;
  classification: DataClassification;
  externalRecipient: string;
  roleMismatch: boolean;
  impossibleTravelKm: string;
}

const INITIAL_FORM: EventFormState = {
  employeeId: 'EMP-5042',
  employeeName: 'Alex Mercer',
  department: 'Core Engineering',
  activityType: 'FILE_DOWNLOAD',
  timestamp: '2026-12-16T14:45:00-08:00',
  ipAddress: '10.24.19.104',
  location: 'San Francisco HQ',
  resource: '/vault/proprietary-chip-schematics',
  failedAttemptCount: '1',
  fileCount: '18',
  dataVolumeMb: '340',
  classification: 'CONFIDENTIAL',
  externalRecipient: '',
  roleMismatch: false,
  impossibleTravelKm: '0',
};

export const EvaluateEventModal: React.FC<EvaluateEventModalProps> = ({
  isOpen,
  onClose,
  onSubmitEvent,
}) => {
  const [form, setForm] = useState<EventFormState>(INITIAL_FORM);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const applyPreset = (preset: 'brute_force' | 'bulk_download' | 'email_forward' | 'off_hours' | 'normal') => {
    setError(null);
    if (preset === 'brute_force') {
      setForm({
        ...INITIAL_FORM,
        employeeId: 'EMP-8120',
        employeeName: 'Clara Voss',
        department: 'Platform Ops',
        activityType: 'LOGIN_FAILED',
        timestamp: '2026-12-16T03:12:00-08:00',
        ipAddress: '185.220.101.99',
        location: 'Berlin Tor Exit',
        resource: 'Admin SSO Gateway',
        failedAttemptCount: '6',
        fileCount: '0',
        dataVolumeMb: '0',
        classification: 'INTERNAL',
      });
    } else if (preset === 'bulk_download') {
      setForm({
        ...INITIAL_FORM,
        employeeId: 'EMP-4091',
        employeeName: 'Devon Brooks',
        department: 'Enterprise Sales',
        activityType: 'FILE_DOWNLOAD',
        timestamp: '2026-12-16T16:05:00-08:00',
        ipAddress: '10.24.18.92',
        location: 'San Francisco HQ',
        resource: '/vault/mna-customer-contracts',
        fileCount: '32',
        dataVolumeMb: '520',
        classification: 'RESTRICTED',
      });
    } else if (preset === 'email_forward') {
      setForm({
        ...INITIAL_FORM,
        employeeId: 'EMP-2088',
        employeeName: 'Marcus Chen',
        department: 'Corporate Finance',
        activityType: 'EMAIL_FORWARD',
        timestamp: '2026-12-16T15:20:00-08:00',
        ipAddress: '10.24.12.40',
        location: 'San Francisco HQ',
        resource: 'Q4_Forecast_Model.xlsx',
        classification: 'CONFIDENTIAL',
        externalRecipient: 'personal.backup@proton.me',
        fileCount: '1',
        dataVolumeMb: '14',
      });
    } else if (preset === 'off_hours') {
      setForm({
        ...INITIAL_FORM,
        employeeId: 'EMP-1042',
        employeeName: 'Elena Vance',
        department: 'Core R&D',
        activityType: 'LOGIN_SUCCESS',
        timestamp: '2026-12-16T02:25:00-08:00',
        ipAddress: '172.16.44.11',
        location: 'San Jose VPN',
        resource: 'Source Code Mirror',
        classification: 'INTERNAL',
        fileCount: '0',
        dataVolumeMb: '0',
      });
    } else {
      setForm({
        ...INITIAL_FORM,
        employeeId: 'EMP-3115',
        employeeName: 'Priya Nair',
        department: 'Legal & Compliance',
        activityType: 'LOGIN_SUCCESS',
        timestamp: '2026-12-16T10:15:00-08:00',
        ipAddress: '10.24.08.15',
        location: 'San Francisco HQ',
        resource: 'Corporate SSO',
        classification: 'INTERNAL',
        fileCount: '0',
        dataVolumeMb: '0',
      });
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const empId = form.employeeId.trim();
    const ip = form.ipAddress.trim();
    const ts = form.timestamp.trim();

    if (!empId) {
      setError('Employee ID is required.');
      return;
    }
    if (!ip) {
      setError('Source IP address is required.');
      return;
    }
    if (!ts || Number.isNaN(Date.parse(ts))) {
      setError('Enter a valid ISO-8601 timestamp (e.g. 2026-12-16T14:45:00-08:00).');
      return;
    }

    const event: TelemetryEvent = {
      id: `EVT-${Math.floor(9100 + Math.random() * 899)}`,
      employeeId: empId,
      employeeName: form.employeeName.trim() || undefined,
      department: form.department.trim() || undefined,
      activityType: form.activityType,
      timestamp: ts,
      ipAddress: ip,
      location: form.location.trim() || undefined,
      resource: form.resource.trim() || undefined,
      details: {
        failedAttemptCount: Number(form.failedAttemptCount) || undefined,
        fileCount: Number(form.fileCount) || undefined,
        dataVolumeMb: Number(form.dataVolumeMb) || undefined,
        classification: form.classification,
        externalRecipient: form.externalRecipient.trim() || undefined,
        isExternalDomain: Boolean(form.externalRecipient.trim()),
        roleMismatch: form.roleMismatch,
        impossibleTravelKm: Number(form.impossibleTravelKm) || undefined,
      },
    };

    onSubmitEvent(event);
    onClose();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="evaluate-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-700 bg-[#111827] p-6">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <h2 id="evaluate-modal-title" className="font-display text-lg font-semibold text-slate-100">
              Evaluate Telemetry Event
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Submit a custom or simulated activity record directly into the Detection &amp; Scoring Engine.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200 cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4">
          <p className="text-xs font-medium text-slate-400">Load Quick Scenario</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => applyPreset('brute_force')}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              Failed Logins (6x)
            </button>
            <button
              type="button"
              onClick={() => applyPreset('bulk_download')}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              Bulk Confidential Download
            </button>
            <button
              type="button"
              onClick={() => applyPreset('email_forward')}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              External Email Forward
            </button>
            <button
              type="button"
              onClick={() => applyPreset('off_hours')}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              02:25 AM Login
            </button>
            <button
              type="button"
              onClick={() => applyPreset('normal')}
              className="rounded-md border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              Normal Sign-In
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="ev-employee-id" className="block text-xs font-medium text-slate-300">
                Employee ID
              </label>
              <input
                id="ev-employee-id"
                type="text"
                value={form.employeeId}
                onChange={(e) => setForm({ ...form, employeeId: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-activity-type" className="block text-xs font-medium text-slate-300">
                Activity Type
              </label>
              <select
                id="ev-activity-type"
                value={form.activityType}
                onChange={(e) => setForm({ ...form, activityType: e.target.value as ActivityType })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                {(Object.keys(ACTIVITY_LABELS) as ActivityType[]).map((type) => (
                  <option key={type} value={type}>
                    {ACTIVITY_LABELS[type]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="ev-timestamp" className="block text-xs font-medium text-slate-300">
                Timestamp (ISO-8601)
              </label>
              <input
                id="ev-timestamp"
                type="text"
                value={form.timestamp}
                onChange={(e) => setForm({ ...form, timestamp: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-ip" className="block text-xs font-medium text-slate-300">
                IP Address
              </label>
              <input
                id="ev-ip"
                type="text"
                value={form.ipAddress}
                onChange={(e) => setForm({ ...form, ipAddress: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-classification" className="block text-xs font-medium text-slate-300">
                Data Classification
              </label>
              <select
                id="ev-classification"
                value={form.classification}
                onChange={(e) =>
                  setForm({ ...form, classification: e.target.value as DataClassification })
                }
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                <option value="PUBLIC">PUBLIC</option>
                <option value="INTERNAL">INTERNAL</option>
                <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                <option value="RESTRICTED">RESTRICTED</option>
              </select>
            </div>

            <div>
              <label htmlFor="ev-resource" className="block text-xs font-medium text-slate-300">
                Target Resource / File
              </label>
              <input
                id="ev-resource"
                type="text"
                value={form.resource}
                onChange={(e) => setForm({ ...form, resource: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-failed-count" className="block text-xs font-medium text-slate-300">
                Failed Login Attempts
              </label>
              <input
                id="ev-failed-count"
                type="number"
                min={0}
                value={form.failedAttemptCount}
                onChange={(e) => setForm({ ...form, failedAttemptCount: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-file-count" className="block text-xs font-medium text-slate-300">
                File Count / Volume (MB)
              </label>
              <div className="mt-1 grid grid-cols-2 gap-2">
                <input
                  id="ev-file-count"
                  type="number"
                  min={0}
                  aria-label="File Count"
                  value={form.fileCount}
                  onChange={(e) => setForm({ ...form, fileCount: e.target.value })}
                  className="h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
                />
                <input
                  id="ev-volume-mb"
                  type="number"
                  min={0}
                  aria-label="Volume in MB"
                  value={form.dataVolumeMb}
                  onChange={(e) => setForm({ ...form, dataVolumeMb: e.target.value })}
                  className="h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="ev-recipient" className="block text-xs font-medium text-slate-300">
                External Email Recipient
              </label>
              <input
                id="ev-recipient"
                type="email"
                placeholder="e.g. outsider@proton.me"
                value={form.externalRecipient}
                onChange={(e) => setForm({ ...form, externalRecipient: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ev-travel" className="block text-xs font-medium text-slate-300">
                Impossible Travel Jump (km)
              </label>
              <input
                id="ev-travel"
                type="number"
                min={0}
                value={form.impossibleTravelKm}
                onChange={(e) => setForm({ ...form, impossibleTravelKm: e.target.value })}
                className="mt-1 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 tabular-nums focus:border-blue-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center gap-2 pt-1">
            <input
              id="ev-role-mismatch"
              type="checkbox"
              checked={form.roleMismatch}
              onChange={(e) => setForm({ ...form, roleMismatch: e.target.checked })}
              className="h-4 w-4 rounded border-slate-600 bg-[#0b1120] text-blue-600 focus:ring-blue-500"
            />
            <label htmlFor="ev-role-mismatch" className="text-xs text-slate-300">
              Flag cross-department role mismatch (activity outside employee scope)
            </label>
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-400">
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-slate-800 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-[#0b1120] px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500 cursor-pointer"
            >
              Score &amp; Add to Feed
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
