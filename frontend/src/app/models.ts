export interface HealthResponse {
  status: string;
  database: string;
  version: string;
}

export interface AlertRecord {
  alert_id: string;
  rule_id: string;
  severity?: string;
  source?: string;
  status?: string;
  analysis_status?: string;
  splunk_sid?: string;
  investigation_id?: string;
  verdict?: string;
  confidence_score?: number;
  confidence_level?: string;
  ai_verdict?: string;
  ai_confidence_score?: number;
  policy_verdict?: string;
  policy_confidence_score?: number;
  activity_disposition?: string;
  attack_outcome?: string;
  guardrail_adjusted?: boolean;
  guardrail_reason?: string;
  soc_validation?: SocValidation;
  raw_alert?: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
  error_message?: string;
}

export interface AlertListResponse {
  success: boolean;
  total: number;
  limit: number;
  skip: number;
  alerts: AlertRecord[];
}

export interface InvestigationRecord {
  investigation_id: string;
  alert_id: string;
  rule_id: string;
  llm_model?: string;
  summary?: string;
  verdict?: string;
  confidence_score?: number;
  confidence_level?: string;
  ai_verdict?: string;
  ai_confidence_score?: number;
  ai_confidence_level?: string;
  policy_verdict?: string;
  policy_confidence_score?: number;
  policy_confidence_level?: string;
  activity_disposition?: string;
  attack_outcome?: string;
  guardrail_adjusted?: boolean;
  guardrail_reason?: string;
  soc_validation?: SocValidation;
  mitre_attack?: unknown[] | string;
  attack_chain?: unknown[] | string;
  evidence?: unknown[] | string;
  business_impact?: string;
  recommended_actions?: unknown[] | string;
  next_steps?: unknown[] | string;
  raw_llm_response?: unknown;
  status?: string;
  created_at?: string;
  completed_at?: string;
}

export interface InvestigationListResponse {
  success: boolean;
  total: number;
  limit: number;
  skip: number;
  investigations: InvestigationRecord[];
}

export interface VerdictStats {
  success: boolean;
  total_investigations: number;
  raw_investigation_count: number;
  unique_alert_count: number;
  classified_count: number;
  true_positive_count: number;
  false_positive_count: number;
  needs_more_data_count: number;
  needs_review_count: number;
  unknown_count: number;
  true_positive_rate: number;
  classified_true_positive_rate: number;
  false_positive_rate: number;
  needs_more_data_rate: number;
  needs_review_rate: number;
}

export interface MitigationResponse {
  success?: boolean;
  rule_id?: string;
  recommended_mitigations?: Record<string, string[]>;
  response_actions?: string[];
}

export interface SocValidation {
  policy_verdict?: string;
  policy_confidence_score?: number;
  policy_confidence_level?: string;
  decision_source?: 'deterministic_policy' | 'ai_validated';
  reasons?: string[];
  features?: SocValidationFeatures;
}

export interface SocValidationFeatures {
  source_ip?: string;
  source_is_external?: boolean;
  raw_event_count?: number;
  attempts?: number;
  status_codes?: number[];
  has_direct_attack_payload?: boolean;
  has_structured_attack_behavior?: boolean;
  has_sensitive_endpoint?: boolean;
  has_authorization_evidence?: boolean;
  has_simulation_marker?: boolean;
}

export interface EndpointTelemetry {
  ok: boolean;
  ms?: number;
  error?: string;
}
