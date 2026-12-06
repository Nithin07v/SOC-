export type UserRole = 'tier1_analyst' | 'tier2_responder' | 'soc_admin';

export type Permission =
  | 'triage:run'
  | 'evidence:inspect'
  | 'iocs:view'
  | 'draft:copy'
  | 'org_context:read'
  | 'cases:read_own'
  | 'cases:read_org'
  | 'cases:note'
  | 'siem:view'
  | 'containment:commands'
  | 'stix:export'
  | 'org_context:write'
  | 'users:manage'
  | 'audit:view';

export interface AuthUser {
  id: string;
  uid: string;
  orgId: string;
  fullName: string;
  email: string;
  emailVerified: boolean;
  role: UserRole;
  status: 'active' | 'suspended';
  permissions: Permission[];
  createdAt: string;
  lastLoginAt?: string;
}

export interface AdminUserRecord {
  id: string;
  uid: string;
  orgId: string;
  fullName: string;
  email: string;
  emailVerified: boolean;
  role: UserRole;
  status: 'active' | 'suspended';
  createdAt: string;
  lastLoginAt?: string;
  isEnvManaged?: boolean;
}

export interface AnalystNote {
  id: string;
  authorUid: string;
  authorEmail: string;
  authorRole: UserRole;
  content: string;
  createdAt: string;
}

export interface AuditLogEntry {
  id: string;
  orgId: string;
  timestamp: string;
  actorEmail: string;
  actorRole: UserRole | 'anonymous' | 'system';
  action: string;
  target?: string;
  outcome: 'ALLOW' | 'DENY';
  details: string;
}

export interface AuthStatusResponse {
  needsAdminBootstrap: boolean;
  envAdminConfigured: boolean;
  firebaseProjectId: string;
  firebaseConfigError?: string;
}

export interface AuthProfileResponse {
  user: AuthUser;
}

export const ROLE_PERMISSIONS: Record<UserRole, Permission[]> = {
  tier1_analyst: [
    'triage:run',
    'evidence:inspect',
    'iocs:view',
    'draft:copy',
    'org_context:read',
    'cases:read_own',
    'cases:note',
  ],
  tier2_responder: [
    'triage:run',
    'evidence:inspect',
    'iocs:view',
    'draft:copy',
    'org_context:read',
    'cases:read_own',
    'cases:read_org',
    'cases:note',
    'siem:view',
    'containment:commands',
    'stix:export',
  ],
  soc_admin: [
    'triage:run',
    'evidence:inspect',
    'iocs:view',
    'draft:copy',
    'org_context:read',
    'cases:read_own',
    'cases:read_org',
    'cases:note',
    'siem:view',
    'containment:commands',
    'stix:export',
    'org_context:write',
    'users:manage',
    'audit:view',
  ],
};

export interface RoleMetadata {
  role: UserRole;
  label: string;
  shortLabel: string;
  clearanceLevel: string;
  summary: string;
  capabilities: string[];
  restrictions: string[];
}

export const ROLE_METADATA: Record<UserRole, RoleMetadata> = {
  tier1_analyst: {
    role: 'tier1_analyst',
    label: 'Tier-1 Triage Analyst',
    shortLabel: 'Tier-1',
    clearanceLevel: 'Default · Least Privilege',
    summary:
      'Minimum-privilege role automatically assigned to every new Firebase-authenticated registration.',
    capabilities: [
      'Upload .eml files, headers, body, and screenshots',
      'Run phishing & BEC triage and inspect defanged IoCs',
      'View own cases and copy employee response drafts',
    ],
    restrictions: [
      'No raw SIEM hunt queries or containment commands',
      'No STIX 2.1 export, org-wide cases, or policy edits',
    ],
  },
  tier2_responder: {
    role: 'tier2_responder',
    label: 'Tier-2 Incident Responder',
    shortLabel: 'Tier-2',
    clearanceLevel: 'Elevated · Admin Approved',
    summary:
      'Granted by a SOC Admin to analysts authorized for org-wide case triage, threat hunts, and containment scripts.',
    capabilities: [
      'All Tier-1 triage capabilities plus org-scoped case access',
      'Live Splunk SPL, Sentinel KQL & Wazuh hunt queries',
      'Executable containment commands & STIX 2.1 export',
    ],
    restrictions: [
      'Read-only organization domain & VIP watchlist',
      'Cannot modify user roles or view access governance',
    ],
  },
  soc_admin: {
    role: 'soc_admin',
    label: 'SOC Administrator',
    shortLabel: 'Admin',
    clearanceLevel: 'Governance · Privileged',
    summary:
      'Full incident response access plus governance over organization domain policy, VIP watchlists, and analyst roles.',
    capabilities: [
      'All Tier-1 and Tier-2 triage & containment capabilities',
      'Modify shared company domain & VIP executive watchlist',
      'Promote/demote roles, revoke sessions & review audit log',
    ],
    restrictions: [
      'Cannot demote or suspend the last active SOC Admin',
    ],
  },
};

export function hasPermission(
  user: AuthUser | null | undefined,
  permission: Permission
): boolean {
  if (!user) return false;
  return user.permissions.includes(permission);
}
