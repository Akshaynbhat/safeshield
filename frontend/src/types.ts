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

/** The email model or the website HTML model: shown with a result, never scored into it. */
export interface ContentModelReading {
  status: string;
  prediction?: string | null;
  risk_score?: number | null;
  level?: string | null;
  evidence: string[];
  indicators: string[];
  model_version?: string | null;
  uncertainty: string[];
  reason?: string | null;
}

export interface EmailAnalysis extends ContentModelReading {
  subject: string;
  sender: string;
  links: string[];
}

export interface PageAnalysis extends ContentModelReading {
  url?: string | null;
  title: string;
}

/** A language model's reading of an opened link (link_ai.py). Shown, never scored. */
export interface LinkAIReading {
  status: string;
  verdict?: string | null;
  confidence?: number | null;
  impersonated_brand?: string | null;
  brand_verified?: boolean | null;
  reasons: string[];
  injection_suspected?: boolean;
  holds_low?: boolean;
  note?: string | null;
  reason?: string | null;
  model?: string | null;
  latency_ms?: number | null;
  limitations: string[];
}

export interface AnalysisResponse {
  link_analysis?: LinkAnalysis | null;
  email_analysis?: EmailAnalysis | null;
  sender_check?: SenderCheck | null;
  page_analysis?: PageAnalysis | null;
  link_ai?: LinkAIReading | null;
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
  final_assessment?: FinalAssessment | null;
  classification?: Classification | null;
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
  classification?: Classification | null;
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
  notes_site?: boolean;
  note_read?: boolean;
  lookalike: LinkPart & { host: string; owned_by?: string | null; brand?: string | null; strength?: string | null; how?: string | null };
  redirects: LinkPart & { hops: { url: string; host: string; status: number }[]; final_host?: string | null };
  domain: LinkPart & { domain?: string | null; registered_on?: string | null; age_days?: number | null };
  page: LinkPart & { title?: string | null; asks_for_login: boolean; asks_for_payment: boolean; asks_for_code: boolean; form_posts_to: string[] };
  official: LinkPart & { official_domain?: string | null; title_similarity?: number | null; text_similarity?: number | null };
  threat_lists: LinkPart;
  signs: { sign: string; strength: string; why: string }[];
  limitations: string[];
  url_classifier?: UrlClassification | null;
}
export interface UrlClassification {
  status: string; prediction: string; risk_score: number | null; confidence: string | null; level: string; evidence: string[];
  features: Record<string, number>; model_version: string | null; uncertainty: string[]; reason: string | null; link_risk: number; counted: boolean; note: string | null;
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

/** Who sent an email, against the official senders it may claim to be (backend sender_check.py). */
export interface SenderCheck {
  status: 'verified' | 'spoofed' | 'impersonation' | 'unconfirmed' | 'ordinary';
  official?: string | null;
  method?: string | null;
  strength?: string | null;
  why: string;
  address: string;
  display_name: string;
  domain: string;
  authenticated: boolean;
  auth_seen: boolean;
}

/** A UPI payment request read from the message (backend payments.py). payee_name is what the request says, not the bank's record. */
export interface PaymentRequest {
  kind: 'pay_link' | 'collect_link' | 'mandate_link' | 'upi_id' | 'collect_notice';
  payee_id?: string | null;
  payee_name?: string | null;
  amount?: string | null;
  note?: string | null;
  merchant: boolean;
  signed: boolean;
  personal?: boolean | null;
  known_handle?: boolean | null;
  notes: string[];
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
  payment_requests?: PaymentRequest[];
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
  final_classification?: Classification | null;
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
  verdict?: 'likely_safe' | 'suspicious' | 'potentially_fraudulent' | null;
  verdict_confidence?: number | null;
  verdict_reason?: string | null;
  examples?: { label_level: string; similarity: number }[];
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
  user: string;
  submission: { text: string | null; url: string | null; redacted_text: string | null; input_hash: string | null; raw_purged_at: string | null };
  pipeline: Record<string, unknown> | null;
  history: ReviewEvent[];
  user_feedback: AdminFeedback[];
  audit: AuditEntry[];
  duplicates: string[];
  submitted_by_you: boolean;
}
export interface FeedbackRecord {
  id: string; case_id: string; final_label: string; final_risk: string; original_risk: string; correction: string | null;
  category: string | null; data_state: string; quality_flags: string[]; reviewer_id: string; created_at: string; sample_text: string | null;
}

// Immediate results, feedback and dashboards (28 November 2026).
export type Classification = 'likely_safe' | 'suspicious' | 'potentially_fraudulent' | 'inconclusive';
export type FeedbackStatus = 'PENDING_REVIEW' | 'UNDER_REVIEW' | 'APPROVED' | 'REJECTED' | 'UNCERTAIN' | 'TRAINING_APPROVED' | 'EVALUATION_LOCKED';
export interface DecisionStep { stage: string; outcome: string; changed_level: boolean }
export interface FinalAssessment {
  classification: Classification;
  risk_level: RiskLevel;
  risk_score: number | null;
  fusion_level: RiskLevel;
  explanation: string;
  evidence: string[];
  uncertainty: string[];
  steps: DecisionStep[];
  secondary: { triggered: boolean; triggers: string[]; checks: string[]; findings: string[]; resolution: string | null };
  model_version: string | null;
}
export interface FeedbackMessage { author_role: string; body: string; created_at: string }
export interface MyFeedback {
  id: string; case_id: string; verdict: 'correct' | 'incorrect'; suggested_classification: Classification | null;
  explanation: string | null; evidence: string | null; created_at: string; status: FeedbackStatus; status_label: string;
  info_requested: boolean; verified_classification: Classification | null; messages: FeedbackMessage[]; note: string;
}
export interface ResultRow {
  case_id: string; created_at: string; submission_type: string; classification: Classification; risk_level: RiskLevel;
  risk_score: number | null; fusion_level: RiskLevel; category: string | null; language: string | null; model_version: string | null;
  preview: string | null; is_replay: boolean; feedback_status: string; feedback_verdict: string | null;
  verification_status: string | null; verified_classification: Classification | null; training_state: string | null; user?: string;
}
export interface ResultsPage { items: ResultRow[]; total: number; page: number; page_size: number; pages: number }
export interface Analytics {
  total: number;
  classification: Record<string, number>;
  risk_level: Record<string, number>;
  submission_type: Record<string, number>;
  feedback_status: Record<string, number>;
  submissions_per_day: { date: string; count: number }[];
  feedback_submitted: number;
  feedback_awaiting_review: number;
  days: number;
  category?: Record<string, number>;
  language?: Record<string, number>;
  model_version?: Record<string, number>;
  risk_score_histogram?: { from: number; to: number; count: number }[];
}
export interface PerformanceEntry {
  source: string; dataset_version: string | null; evaluated_at: string | null; model: string | null; n: number | null; line: string;
  precision: number | null; recall: number | null; f1: number | null; false_positive_rate: number | null; false_negative_rate: number | null;
  pr_auc: number | null; brier: number | null; ece: number | null; note: string;
}
export interface AdminAnalytics extends Analytics {
  feedback: Record<FeedbackStatus, number>;
  feedback_by_verdict: Record<string, number>;
  feedback_decisions_per_day: { date: string; status: string; count: number }[];
  admin_activity: { date: string; actor: string; actions: number }[];
  training_samples_per_day: { date: string; count: number }[];
  training_approved_samples: number;
  evaluation_locked_samples: number;
  dataset_versions: { version: string; created_at: string; training_rows: number; evaluation_rows: number }[];
  verified_corrections: { verified_cases: number; ai_result_kept: number; ai_result_corrected: number; false_positives_found: number; false_negatives_found: number; note: string };
  deployed_model: { registry_active: string; label: string };
  model_performance: PerformanceEntry[];
  audit_chain: { intact: boolean; broken_at: number | null; entries: number };
}
export interface AdminFeedback {
  id: string; case_id: string; user: string; verdict: 'correct' | 'incorrect'; suggested_classification: Classification | null;
  explanation: string | null; evidence: string | null; status: FeedbackStatus; info_requested: boolean; flags: string[];
  original_classification: Classification; original_risk_level: RiskLevel; original_risk_score: number | null; original_model_version: string | null;
  created_at: string; decided_by: string | null; decided_at: string | null; decision_explanation: string | null;
  verified_classification: Classification | null; verified_sample_id: string | null; training_decided_by: string | null;
  messages: FeedbackMessage[]; preview?: string | null;
}
export interface AuditEntry { seq: number; at: string; actor: string; actor_role: string; action: string; target_type: string; target_id: string; details: Record<string, unknown> }

/** The Evaluation page (backend/api/app/evaluation.py). */
export interface BinaryScores {
  n: number;
  matrix: { tp: number; fn: number; fp: number; tn: number };
  precision: number | null; recall: number | null; f1: number | null; accuracy: number | null;
  false_positive_rate: number | null; false_negative_rate: number | null; inconclusive_rate: number | null;
}

export interface ThreeWayScores {
  matrix: Record<string, Record<string, number>>;
  per_class: Record<string, { support: number; precision: number | null; recall: number | null; f1: number | null }>;
  macro: { precision: number | null; recall: number | null; f1: number | null };
  accuracy: number | null;
}

export interface EvaluationRun {
  run_at: string; seconds: number; n: number; model?: string; contextual_ai?: string; expected: Record<string, number>;
  binary: BinaryScores; three_way: ThreeWayScores;
  breakdown: Record<'channel' | 'language', Record<string, Omit<BinaryScores, 'matrix'> & { exact: number | null }>>;
  errors: { id: string; channel: string; language: string; expected: string; predicted: string; risk_level: string; score: number | null; why: string; explanation: string; steps: string[] }[];
  near_misses: string[];
  caveats: string[];
}

export interface EvaluationPage {
  latest: EvaluationRun | null;
  history: { run_at: string; n: number; contextual_ai?: string; model?: string; precision: number | null; recall: number | null; f1: number | null; accuracy: number | null; false_positive_rate: number | null }[];
  verified: { n: number; binary: BinaryScores | null; three_way: ThreeWayScores | null; note: string };
  cases: number;
  job: { status: 'idle' | 'running' | 'done' | 'failed'; use_ai?: boolean; started_at?: string; done?: number; total?: number; error?: string | null };
  contextual_ai_configured: boolean;
}

export interface EvaluationSummary {
  run_at: string; n: number; contextual_ai?: string; model?: string;
  precision: number | null; recall: number | null; f1: number | null; accuracy: number | null;
  false_positive_rate: number | null; false_negative_rate: number | null;
  by_channel: Record<string, { n: number; precision: number | null; recall: number | null; false_positive_rate: number | null }>;
  note: string;
}
