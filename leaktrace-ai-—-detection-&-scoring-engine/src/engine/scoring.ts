import type { RiskLevel, RuleMatch, TelemetryEvent } from './types';
import { isTrustedIp } from './rules';
import type { DetectionConfig } from './types';

export interface ScoreComputation {
  riskScore: number;
  riskLevel: RiskLevel;
  reason: string;
}

/**
 * Computes a deterministic risk score (0–100) and classification band:
 * - Low Risk (0–34): Normal activity
 * - Medium Risk (35–69): Unusual activity
 * - High Risk (70–100): Multiple failed logins, bulk downloads, suspicious external forwarding, or compounded threats
 */
export function computeRiskScore(
  event: TelemetryEvent,
  matchedRules: RuleMatch[],
  config: DetectionConfig
): ScoreComputation {
  if (matchedRules.length === 0) {
    const baseNormalScore = computeBaselineNormalScore(event, config);
    return {
      riskScore: baseNormalScore,
      riskLevel: 'Low Risk',
      reason: 'Normal activity within approved working hours and baseline access policy.',
    };
  }

  // Primary driver is the highest-severity rule, plus diminishing-return stacking
  // for additional correlated rules fired on the same event.
  const sortedRules = [...matchedRules].sort((a, b) => b.points - a.points);
  const primaryPoints = sortedRules[0].points;
  const secondaryBonus = sortedRules
    .slice(1)
    .reduce((sum, rule) => sum + Math.round(rule.points * 0.35), 0);

  let rawScore = Math.min(100, primaryPoints + secondaryBonus);

  const hasHighRiskRule = matchedRules.some((r) => r.severity === 'High Risk');
  const hasMediumRiskRule = matchedRules.some((r) => r.severity === 'Medium Risk');

  if (hasHighRiskRule) {
    rawScore = Math.max(70, rawScore);
  } else if (hasMediumRiskRule) {
    rawScore = Math.max(35, rawScore);
  }

  const riskLevel = classifyScore(rawScore);
  const reason = sortedRules.map((r) => r.reason).join(' ');

  return {
    riskScore: rawScore,
    riskLevel,
    reason,
  };
}

export function classifyScore(score: number): RiskLevel {
  if (score >= 70) return 'High Risk';
  if (score >= 35) return 'Medium Risk';
  return 'Low Risk';
}

function computeBaselineNormalScore(event: TelemetryEvent, config: DetectionConfig): number {
  let baseline = 6;
  if (!isTrustedIp(event.ipAddress, config)) {
    baseline += 8;
  }
  if (event.activityType === 'LOGIN_FAILED') {
    baseline += Math.min(14, (event.details.failedAttemptCount ?? 1) * 5);
  } else if (
    event.details.classification === 'CONFIDENTIAL' ||
    event.details.classification === 'RESTRICTED'
  ) {
    baseline += 10;
  } else if (event.activityType === 'FILE_DOWNLOAD') {
    baseline += 6;
  }
  return Math.min(30, baseline);
}
