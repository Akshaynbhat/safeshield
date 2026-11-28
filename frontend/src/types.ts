// Shapes of the API's responses. API_CONTRACTS.md is the authority; these only describe it.

export type RiskLevel = 'low' | 'moderate' | 'high' | 'critical' | 'inconclusive';
export type ModuleStatus = 'complete' | 'unavailable' | 'not_applicable';

export interface ModuleResult {
  status: ModuleStatus;
  score: number | null;
  confidence: number | null;
  evidence: string[];
  limitations: string[];
}

export interface Claim {
  id: string;
  text: string;
  verdict: string;
  rationale: string;
}

export interface AnalysisResponse {
  link_analysis?: LinkAnalysis | null;
  claim_analysis?: { entity_model_status?: string; verification?: { status?: string; reason?: string | null; comparison_status?: string; comparison_reason?: string | null; providers?: { name: string; status: string; reason?: string | null; result_count: number }[] } } | null;
  scam_analysis?: ScamAnalysis | null;
  unified_risk?: UnifiedRisk | null;
  safety_recommendations?: SafetyRecommendation[];
  extracted_urls?: string[];
  case_id: string;
  created_at: string;
  overall_risk: RiskLevel;
  summary: string;
  modules: Record<string, ModuleResult>;
  claims: Claim[];
  uncertainties: string[];
  recommended_actions: string[];
  is_replay: boolean;
  replay_label: string | null;
  contextual_analysis?: ContextualAnalysis | null;
  review?: ReviewState | null;
}

export interface CaseSummary {
  case_id: string;
  created_at: string;
  overall_risk: RiskLevel;
  summary: string;
  is_replay: boolean;
  replay_label: string | null;
  review_status?: ReviewStatus | null;
}

export interface CaseHistory {
  cases: CaseSummary[];
  total: number;
}

export interface Benchmark {
  results_file?: string;
  /** What the results file shows, in a sentence, for checks without image counts. */
  summary?: string;
  dataset?: string;
  n_real?: number;
  n_fake?: number;
  flagged_fake?: number;
  flagged_real?: number;
  low_fake?: number;
  low_real?: number;
  auc?: number | null;
  measured_at?: string;
  applies_to?: string;
}

export interface ExplanationCheck {
  check_id: string;
  module: string;
  label: string;
  legacy_alias?: boolean;
  status: string | null;
  result: string;
  reasoning: string | string[];
  benchmark: Benchmark | null;
  artifacts: Record<string, string>[];
  limitations: string[];
}

export interface Explanation {
  case_id: string;
  what_was_submitted: string[];
  what_was_detected: string[];
  supports: string[];
  refutes: string[];
  uncertainties: string[];
  checks: ExplanationCheck[];
  missing_checks: { module: string; status: string; reason: string }[];
}

export interface Scenario {
  id: string;
  title: string;
  description: string;
  label: string;
}

export interface LinkPart { status: string; reason?: string | null }
export interface LinkAnalysis {
  assessment: string;
  requested_host: string;
  live_failed?: boolean;
  model_score?: number | null;
  url_model_score?: number | null;
  url_model_counts?: boolean;
  host_kind?: string | null;
  host_operator?: string | null;
  address_unjudgeable?: boolean;
  lookalike: LinkPart & { host: string; owned_by?: string | null; brand?: string | null; strength?: string | null; how?: string | null };
  redirects: LinkPart & { hops: { url: string; host: string; status: number }[]; final_host?: string | null };
  domain: LinkPart & { domain?: string | null; registered_on?: string | null; age_days?: number | null };
  page: LinkPart & { title?: string | null; asks_for_login: boolean; asks_for_payment: boolean; asks_for_code: boolean; form_posts_to: string[] };
  official: LinkPart & { official_domain?: string | null; title_similarity?: number | null; text_similarity?: number | null };
  threat_lists: LinkPart;
  signs: { sign: string; strength: string; why: string }[];
  limitations: string[];
}
export interface RiskComponent {
  name: string;
  label: string;
  status: string;
  counted: boolean;
  score?: number | null;
  weight: number;
  evidence: string[];
  note?: string | null;
  results_file?: string | null;
}
export interface UnifiedRisk {
  level: string;
  score?: number | null;
  trust_score: number | null;
  trust_note: string;
  components: RiskComponent[];
}
export interface Overview {
  investigations: number;
  replays: number;
  total_saved: number;
  read_limit_reached: boolean;
  risk_distribution: Record<string, number>;
  suspicious_urls: { case_id: string; host: string; signs: number }[];
  claims_to_verify: { case_id: string; text: string; verdict: string }[];
  recent_high_risk: { case_id: string; level: string; created_at: string; summary: string }[];
  awaiting_review?: number;
}

export interface ScamAnalysis {
  assessment: string;
  categories?: string[];
  signs: { sign: string; category: string; strength: string; why: string; quote: string; source?: string }[];
  model_status?: string;
  model_reason?: string | null;
  model_score?: number | null;
  model_id?: string | null;
  scam_score?: number | null;
  score_basis?: string | null;
  score_meaning?: string | null;
  factors?: { name: string; label: string; effect: number }[];
  influences?: { quote: string; alone: number; source?: string }[];
  nothing_asked?: boolean;
  too_little_text?: boolean;
  has_specifics?: boolean;
  model_results_file?: string | null;
  sources?: { source: string; characters: number; confidence?: number | null; uncertain: boolean }[];
  limitations: string[];
}
export interface SafetyRecommendation { id: string; action: string; because: string; priority: string }
export interface AccountState { email: string | null; auth_required: boolean; signup_enabled: boolean; is_admin?: boolean }

// The mandatory review (28 November 2026). The server withholds unreviewed results from everyone but reviewers.
export type ReviewStatus = 'pending' | 'needs_evidence' | 'approved' | 'corrected' | 'uncertain';
export interface ReviewState {
  status: ReviewStatus;
  published: boolean;
  final_risk: RiskLevel | null;
  original_risk: RiskLevel | null;
  correction: string | null;
  note_to_user: string | null;
  reviewed_at: string | null;
  version: number;
  message: string;
}
export interface ContextualFinding { kind: string; detail: string; quote?: string | null }
export interface ContextualAnalysis {
  status: ModuleStatus;
  provider: string;
  model?: string | null;
  is_language_model: boolean;
  reason?: string | null;
  intent: string;
  suspicious_indicators: ContextualFinding[];
  legitimate_indicators: ContextualFinding[];
  contradictions: string[];
  unverified: string[];
  evidence_sufficiency: string;
  uncertainty: string;
  admin_attention: string[];
  injection_suspected: boolean;
  limitations: string[];
  usage?: { input_tokens: number; output_tokens: number; estimated_cost_usd: number } | null;
}
export interface QueueItem {
  case_id: string;
  created_at: string;
  overall_risk: RiskLevel;
  summary: string;
  is_replay: number | boolean;
  status: ReviewStatus;
  final_risk: RiskLevel | null;
  version: number | null;
  duplicates: number;
}
export interface ReviewEvent {
  id: string; action: string; status: string; original_risk: string; final_risk: string | null; correction: string | null;
  reason: string | null; category: string | null; note_to_user: string | null; reviewer_id: string; created_at: string; version: number;
}
export interface ReviewCase {
  case: AnalysisResponse;
  submission: { text: string | null; url: string | null; redacted_text: string | null; input_hash: string | null; raw_purged_at: string | null };
  pipeline: Record<string, unknown> | null;
  history: ReviewEvent[];
  duplicates: string[];
  submitted_by_you: boolean;
}
export interface FeedbackRecord {
  id: string; case_id: string; final_label: string; final_risk: string; original_risk: string; correction: string | null;
  category: string | null; data_state: string; quality_flags: string[]; reviewer_id: string; created_at: string; sample_text: string | null;
}
