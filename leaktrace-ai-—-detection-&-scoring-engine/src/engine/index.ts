export {
  DetectionEngine,
  evaluateActivityBatch,
  evaluateActivityEvent,
  summarizeDetections,
} from './engine';
export {
  ACTIVITY_LABELS,
  DEFAULT_DETECTION_CONFIG,
  RULE_CATALOG,
  evaluateEventRules,
  extractEmailDomain,
  getTimestampClockParts,
  isTrustedIp,
} from './rules';
export { classifyScore, computeRiskScore } from './scoring';
export { SAMPLE_TELEMETRY_EVENTS } from './sampleData';
export type {
  ActivityType,
  DataClassification,
  DetectionConfig,
  DetectionResult,
  EngineSummary,
  RiskLevel,
  RuleCategory,
  RuleDefinitionMetadata,
  RuleMatch,
  TelemetryEvent,
  TelemetryEventDetails,
} from './types';
