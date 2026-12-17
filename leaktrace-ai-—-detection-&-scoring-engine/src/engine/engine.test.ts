import test from 'node:test';
import assert from 'node:assert/strict';
import { DetectionEngine, SAMPLE_TELEMETRY_EVENTS } from './index';
import type { TelemetryEvent } from './types';

test('detects multiple failed login attempts as High Risk (>= 70)', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-1',
    employeeId: 'EMP-100',
    activityType: 'LOGIN_FAILED',
    timestamp: '2026-12-16T10:15:00-08:00',
    ipAddress: '198.51.100.22',
    details: { failedAttemptCount: 6 },
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'High Risk');
  assert.ok(result.riskScore >= 70 && result.riskScore <= 100);
  assert.ok(result.matchedRules.some((r) => r.category === 'FAILED_LOGINS'));
});

test('correlates sequential failed login events within 15-minute window', () => {
  const engine = new DetectionEngine();
  const events: TelemetryEvent[] = [1, 2, 3, 4].map((idx) => ({
    id: `SEQ-${idx}`,
    employeeId: 'EMP-200',
    activityType: 'LOGIN_FAILED',
    timestamp: `2026-12-16T11:0${idx}:00-08:00`,
    ipAddress: '10.0.0.14',
    details: { failedAttemptCount: 1 },
  }));

  const results = engine.evaluateBatch(events);
  assert.equal(results[0].riskLevel, 'High Risk');
  assert.ok(results[0].reason.includes('4 failed login attempts'));
});

test('detects unusual login time outside working hours as Medium Risk', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-2',
    employeeId: 'EMP-101',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T02:15:00-08:00',
    ipAddress: '10.24.10.12',
    details: {},
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'Medium Risk');
  assert.ok(result.riskScore >= 35 && result.riskScore <= 69);
  assert.ok(result.matchedRules.some((r) => r.category === 'UNUSUAL_LOGIN_TIME'));
});

test('detects bulk confidential file downloads as High Risk', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-3',
    employeeId: 'EMP-102',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T14:00:00-08:00',
    ipAddress: '10.24.10.18',
    details: {
      fileCount: 25,
      dataVolumeMb: 400,
      classification: 'CONFIDENTIAL',
    },
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'High Risk');
  assert.ok(result.riskScore >= 70);
  assert.ok(result.matchedRules.some((r) => r.category === 'BULK_DOWNLOAD'));
});

test('detects suspicious external email forwarding as High Risk', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-4',
    employeeId: 'EMP-103',
    activityType: 'EMAIL_FORWARD',
    timestamp: '2026-12-16T15:30:00-08:00',
    ipAddress: '10.24.10.20',
    details: {
      externalRecipient: 'outsider@proton.me',
      classification: 'CONFIDENTIAL',
      isExternalDomain: true,
    },
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'High Risk');
  assert.ok(result.riskScore >= 70);
  assert.ok(result.matchedRules.some((r) => r.category === 'EXTERNAL_EMAIL_FORWARDING'));
});

test('detects unusual employee activity (role mismatch / impossible travel) as Medium Risk', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-5',
    employeeId: 'EMP-104',
    activityType: 'DB_QUERY',
    timestamp: '2026-12-16T13:00:00-08:00',
    ipAddress: '10.24.10.50',
    details: {
      roleMismatch: true,
      impossibleTravelKm: 1200,
    },
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'Medium Risk');
  assert.ok(result.riskScore >= 35 && result.riskScore <= 69);
  assert.ok(result.matchedRules.some((r) => r.category === 'UNUSUAL_ACTIVITY'));
});

test('scores normal baseline activity as Low Risk (< 35)', () => {
  const engine = new DetectionEngine();
  const event: TelemetryEvent = {
    id: 'T-6',
    employeeId: 'EMP-105',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T10:00:00-08:00',
    ipAddress: '10.24.10.55',
    details: {},
  };

  const result = engine.evaluateEvent(event);
  assert.equal(result.riskLevel, 'Low Risk');
  assert.ok(result.riskScore < 35);
  assert.equal(result.isSuspicious, false);
});

test('summarizes sample telemetry accurately', () => {
  const engine = new DetectionEngine();
  const results = engine.evaluateBatch(SAMPLE_TELEMETRY_EVENTS);
  const summary = engine.summarize(results);

  assert.equal(summary.totalEventsScanned, SAMPLE_TELEMETRY_EVENTS.length);
  assert.equal(summary.totalDetectedIncidents, summary.highRiskCount + summary.mediumRiskCount);
  assert.ok(summary.highRiskCount >= 4);
  assert.ok(summary.mediumRiskCount >= 3);
  assert.ok(summary.lowRiskCount >= 3);
});
