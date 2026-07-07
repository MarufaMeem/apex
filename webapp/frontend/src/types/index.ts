// ─── Shared enums ────────────────────────────────────────────────────────────

// ─── Policy Engine types ──────────────────────────────────────────────────────

export type PolicyDomain = 'medical' | 'financial' | 'legal' | 'generic' | 'generic_insurance'
export type PolicyRegulation = 'hipaa' | 'gdpr' | 'ccpa' | 'none'
export type PolicyStrategyOverride = 'none' | 'force_zkp' | 'force_sd' | 'force_dp' | 'force_plain' | 'block'

export interface DisclosurePolicy {
  id: string
  name: string
  domain: PolicyDomain
  regulation: PolicyRegulation
  max_risk_allowed: number
  forbidden_attributes: string[]
  disclosure_schema: Record<string, string[]>
  requires_consent: boolean
  audit_required: boolean
  strategy_override: PolicyStrategyOverride
  parent_policy_id: string | null
  metadata: Record<string, unknown>
  active: boolean
  created_at: string
  updated_at: string
}

export interface PolicyCreate {
  name: string
  domain: PolicyDomain
  regulation?: PolicyRegulation
  max_risk_allowed?: number
  forbidden_attributes?: string[]
  disclosure_schema?: Record<string, string[]>
  requires_consent?: boolean
  strategy_override?: PolicyStrategyOverride
}

export interface PolicyUpdate {
  name?: string
  domain?: PolicyDomain
  regulation?: PolicyRegulation
  max_risk_allowed?: number
  forbidden_attributes?: string[]
  disclosure_schema?: Record<string, string[]>
  requires_consent?: boolean
  strategy_override?: PolicyStrategyOverride
  active?: boolean
}

export interface PolicyEvaluationResult {
  policy_id: string
  policy_name: string
  allowed: boolean
  recommended_mode: string
  blocked_reason: string | null
  attribute_restrictions: string[]
}

// ─── Shared enums ────────────────────────────────────────────────────────────

export type SecurityMode = 'ZKP' | 'SD' | 'DP' | 'PLAIN' | 'BLOCKED'
export type TrustTier = 'VERIFIED' | 'ESTABLISHED' | 'PROVISIONAL' | 'RESTRICTED' | 'UNTRUSTED'
export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL'
export type VerificationStatus = 'pending' | 'in_progress' | 'completed' | 'failed' | 'blocked'
export type CredentialStatus = 'active' | 'revoked' | 'expired' | 'suspended'
export type UserRole = 'admin' | 'researcher' | 'operator' | 'viewer'

// ─── Domain models ───────────────────────────────────────────────────────────

export interface User {
  id: string
  email: string
  display_name: string
  role: UserRole
  status: string
}

export interface Credential {
  id: string
  type: string
  issuer_id: string
  subject_id: string
  status: CredentialStatus
  attribute_count: number
  issued_at: string
}

export interface VerificationRequest {
  id: string
  requester_id: string
  target_id: string
  task: string
  domain: string
  status: VerificationStatus
  mode: SecurityMode | null
  risk_level: RiskLevel | null
  transaction_id: string
  created_at: string
}

export interface TrustScore {
  id: string
  agent_id: string
  numeric_score: number
  tier: TrustTier
  interaction_count: number
}

export interface PrivacyBudget {
  id: string
  subject_id: string
  total_consumed: number
  ceiling: number
  entry_count: number
}

export interface AuditEvent {
  id: string
  event_type: string
  transaction_id: string
  actor_id: string | null
  subject_id: string | null
  details: Record<string, unknown>
  chain_hash: string
  created_at: string
}

export interface SystemStatus {
  subsystems: Record<string, { status: string; phase?: string; events?: number }>
}

// ─── API response wrapper ─────────────────────────────────────────────────────

export interface ApiResponse<T = unknown> {
  success: boolean
  data: T | null
  error: string | null
  error_code: string | null
}

// ─── UI helpers ───────────────────────────────────────────────────────────────

export interface NavItem {
  label: string
  path: string
  icon: React.ComponentType<{ size?: number; className?: string }>
  badge?: string
  section?: string
}

export interface MetricCardData {
  label: string
  value: string | number
  subtitle?: string
  trend?: 'up' | 'down' | 'neutral'
  color?: 'indigo' | 'emerald' | 'amber' | 'rose' | 'slate' | 'violet' | 'sky'
}
