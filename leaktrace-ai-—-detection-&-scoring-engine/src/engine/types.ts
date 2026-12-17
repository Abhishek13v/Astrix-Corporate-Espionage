/**
 * LEAKTRACE AI — Reusable Detection & Scoring Engine Types
 * Zero-dependency domain contracts for corporate espionage telemetry evaluation.
 */

export type RiskLevel = 'Low Risk' | 'Medium Risk' | 'High Risk';

export type ActivityType =
  | 'LOGIN_FAILED'
  | 'LOGIN_SUCCESS'
  | 'FILE_DOWNLOAD'
  | 'EMAIL_FORWARD'
  | 'USB_TRANSFER'
  | 'PERMISSION_CHANGE'
  | 'DB_QUERY'
  | 'AFTER_HOURS_ACCESS';

export type DataClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export type RuleCategory =
  | 'FAILED_LOGINS'
  | 'UNUSUAL_LOGIN_TIME'
  | 'BULK_DOWNLOAD'
  | 'EXTERNAL_EMAIL_FORWARDING'
  | 'UNUSUAL_ACTIVITY';

export interface TelemetryEventDetails {
  /** Number of failed login attempts reported in burst or session. */
  failedAttemptCount?: number;
  /** Number of files accessed or downloaded in the operation. */
  fileCount?: number;
  /** Total payload size in megabytes. */
  dataVolumeMb?: number;
  /** Sensitivity classification of the accessed resource or attachment. */
  classification?: DataClassification;
  /** Target email address for forwarding events. */
  externalRecipient?: string;
  /** Explicit flag indicating an external recipient domain. */
  isExternalDomain?: boolean;
  /** True when the employee accessed systems outside their assigned role/department. */
  roleMismatch?: boolean;
  /** Geographic distance (km) from prior authenticated session within a short window. */
  impossibleTravelKm?: number;
  /** Approved maintenance or on-call exception for off-hours access. */
  offHoursOverrideApproved?: boolean;
  /** True when privilege escalation or unauthorized share was detected. */
  privilegeEscalation?: boolean;
  /** Human-readable context describing the operation. */
  actionDescription?: string;
}

export interface TelemetryEvent {
  id: string;
  employeeId: string;
  employeeName?: string;
  department?: string;
  activityType: ActivityType;
  /** ISO-8601 timestamp string (e.g. "2026-12-16T02:41:10Z" or with offset). */
  timestamp: string;
  ipAddress: string;
  location?: string;
  resource?: string;
  details: TelemetryEventDetails;
}

export interface RuleMatch {
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  points: number;
  severity: RiskLevel;
  reason: string;
}

export interface DetectionResult {
  eventId: string;
  employeeId: string;
  employeeName?: string;
  department?: string;
  activityType: ActivityType;
  activityLabel: string;
  timestamp: string;
  ipAddress: string;
  location?: string;
  riskScore: number;
  riskLevel: RiskLevel;
  isSuspicious: boolean;
  reason: string;
  matchedRules: RuleMatch[];
  rawEvent: TelemetryEvent;
}

export interface DetectionConfig {
  /** Start of standard corporate working hours (0-23, inclusive). */
  workingHoursStart: number;
  /** End of standard corporate working hours (0-23, exclusive). */
  workingHoursEnd: number;
  /** Minimum failed login attempts to trigger High Risk alert. */
  failedLoginThreshold: number;
  /** Rolling window in minutes for correlating sequential failed logins per employee. */
  failedLoginWindowMinutes: number;
  /** Minimum confidential/restricted files downloaded to flag bulk exfiltration. */
  bulkDownloadFileThreshold: number;
  /** Minimum confidential/restricted megabytes downloaded to flag bulk exfiltration. */
  bulkDownloadVolumeMbThreshold: number;
  /** Impossible travel distance threshold in kilometers. */
  impossibleTravelKmThreshold: number;
  /** Corporate domains considered safe for internal email forwarding. */
  trustedInternalDomains: string[];
  /** Internal RFC-1918 / corporate VPN IPv4 prefixes. */
  trustedIpPrefixes: string[];
  /** High-risk public webmail or disposable domains for external forwarding checks. */
  suspiciousWebmailDomains: string[];
}

export interface EngineSummary {
  totalEventsScanned: number;
  totalDetectedIncidents: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  averageRiskScore: number;
}

export interface RuleDefinitionMetadata {
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  targetRiskLevel: RiskLevel;
  basePoints: number;
  summary: string;
  triggerCondition: string;
}
