import { ACTIVITY_LABELS, DEFAULT_DETECTION_CONFIG, evaluateEventRules } from './rules';
import { computeRiskScore } from './scoring';
import type { DetectionConfig, DetectionResult, EngineSummary, TelemetryEvent } from './types';

/**
 * Reusable Detection & Scoring Engine for LEAKTRACE AI.
 * Evaluates single telemetry events or batches of corporate activity logs using
 * deterministic, zero-external-API security rules.
 */
export class DetectionEngine {
  private readonly config: DetectionConfig;

  constructor(customConfig: Partial<DetectionConfig> = {}) {
    this.config = {
      ...DEFAULT_DETECTION_CONFIG,
      ...customConfig,
    };
  }

  public getConfig(): DetectionConfig {
    return { ...this.config };
  }

  /**
   * Evaluates a single TelemetryEvent against all detection rules.
   * Optionally accepts contextEvents for cross-event correlation (e.g., sequential failed logins).
   */
  public evaluateEvent(
    event: TelemetryEvent,
    contextEvents: TelemetryEvent[] = []
  ): DetectionResult {
    const matchedRules = evaluateEventRules(event, contextEvents, this.config);
    const { riskScore, riskLevel, reason } = computeRiskScore(event, matchedRules, this.config);

    return {
      eventId: event.id,
      employeeId: event.employeeId,
      employeeName: event.employeeName,
      department: event.department,
      activityType: event.activityType,
      activityLabel: ACTIVITY_LABELS[event.activityType] ?? event.activityType,
      timestamp: event.timestamp,
      ipAddress: event.ipAddress,
      location: event.location,
      riskScore,
      riskLevel,
      isSuspicious: riskLevel !== 'Low Risk',
      reason,
      matchedRules,
      rawEvent: event,
    };
  }

  /**
   * Evaluates an array of TelemetryEvents with full cross-event correlation,
   * returning results ordered by newest timestamp first.
   */
  public evaluateBatch(events: TelemetryEvent[]): DetectionResult[] {
    return events
      .map((event) => this.evaluateEvent(event, events))
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  }

  /**
   * Computes aggregate KPI metrics from evaluated DetectionResults.
   */
  public summarize(results: DetectionResult[]): EngineSummary {
    const highRiskCount = results.filter((r) => r.riskLevel === 'High Risk').length;
    const mediumRiskCount = results.filter((r) => r.riskLevel === 'Medium Risk').length;
    const lowRiskCount = results.filter((r) => r.riskLevel === 'Low Risk').length;
    const totalDetectedIncidents = highRiskCount + mediumRiskCount;
    const averageRiskScore =
      results.length === 0
        ? 0
        : Math.round(results.reduce((sum, r) => sum + r.riskScore, 0) / results.length);

    return {
      totalEventsScanned: results.length,
      totalDetectedIncidents,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      averageRiskScore,
    };
  }
}

export function evaluateActivityEvent(
  event: TelemetryEvent,
  contextEvents: TelemetryEvent[] = [],
  config?: Partial<DetectionConfig>
): DetectionResult {
  return new DetectionEngine(config).evaluateEvent(event, contextEvents);
}

export function evaluateActivityBatch(
  events: TelemetryEvent[],
  config?: Partial<DetectionConfig>
): DetectionResult[] {
  return new DetectionEngine(config).evaluateBatch(events);
}

export function summarizeDetections(results: DetectionResult[]): EngineSummary {
  return new DetectionEngine().summarize(results);
}
