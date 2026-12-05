export type VerdictType = 'MALICIOUS' | 'SUSPICIOUS_BEC' | 'SPAM' | 'BENIGN';

export type AuthCheckStatus = 'PASS' | 'FAIL' | 'SOFTFAIL' | 'NEUTRAL' | 'NONE' | 'UNKNOWN';

export type IoCType = 'URL' | 'DOMAIN' | 'IP' | 'FILE_HASH';

export type IoCSeverity = 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type DepartmentOption = 'Finance' | 'HR' | 'IT' | 'Executive' | 'Legal' | 'Sales' | 'General';

export interface VipExecutive {
  id: string;
  name: string;
  title: string;
}

export interface OrganizationContext {
  companyDomain: string;
  vipExecutives: VipExecutive[];
  targetDepartment: DepartmentOption;
}

export interface ScreenshotPayload {
  mimeType: 'image/png' | 'image/jpeg' | 'image/webp';
  base64: string;
  fileName: string;
  sizeBytes: number;
}

export interface TriageRequestPayload {
  headers: string;
  body: string;
  fileName?: string;
  screenshot?: {
    mimeType: 'image/png' | 'image/jpeg' | 'image/webp';
    base64: string;
  };
  organizationContext: OrganizationContext;
}

export interface MitreAttackRef {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
}

export interface AuthForensics {
  spf: AuthCheckStatus;
  dkim: AuthCheckStatus;
  dmarc: AuthCheckStatus;
  fromAddress: string;
  replyToAddress: string;
  returnPath: string;
  alignmentStatus: 'ALIGNED' | 'MISMATCH' | 'THIRD_PARTY_RELAY' | 'INCOMPLETE';
  alignmentDetails: string;
  originatingIp: string;
  thirdPartyMailerNote: string;
  anomalies: string[];
}

export interface ExtractedIoC {
  type: IoCType;
  value: string;
  riskReason: string;
  severity: IoCSeverity;
}

export interface SiemQueries {
  splunkSpl: string;
  sentinelKql: string;
  wazuhOpenSearch: string;
}

export interface EmployeeResponseDraft {
  subject: string;
  body: string;
}

export interface GroundingSource {
  title: string;
  domain: string;
}

export interface TriageReport {
  id: string;
  analyzedAt: string;
  subjectSummary: string;
  verdict: VerdictType;
  confidenceScore: number;
  mitreAttack: MitreAttackRef;
  recommendedAction: string;
  promptInjectionDetected: boolean;
  promptInjectionDetails: string;
  executiveRationale: string[];
  authForensics: AuthForensics;
  iocs: ExtractedIoC[];
  siemQueries: SiemQueries;
  employeeResponseDraft: EmployeeResponseDraft;
  groundingSources: GroundingSource[];
  groundingSummary: string;
}

export interface TriageHistoryItem {
  id: string;
  analyzedAt: string;
  label: string;
  verdict: VerdictType;
  confidenceScore: number;
  techniqueId: string;
  headers: string;
  body: string;
  fileName?: string;
  report: TriageReport;
}

export interface SampleEmailPreset {
  id: string;
  name: string;
  category: string;
  shortDescription: string;
  fileName: string;
  targetDepartment: DepartmentOption;
  headers: string;
  body: string;
}
