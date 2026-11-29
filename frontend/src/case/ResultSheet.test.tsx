import { describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { keyReasons, readings } from './ResultSheet';

// The Internshala case of 29 November 2026: wording alone at 55, the AI 95% sure it is safe.
const report = {
  case_id: 'c1', created_at: '2026-11-29T10:00:00Z', overall_risk: 'moderate', classification: 'suspicious', summary: '',
  modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false,
  scam_analysis: { assessment: 'none_found', signs: [], scam_score: 0.862 },
  unified_risk: { level: 'moderate', score: 0.55, components: [{ name: 'scam', label: 'Scam message checks', status: 'complete', counted: true, blocks_low: false, score: 0.55, weight: 1, evidence: [] }] },
  contextual_analysis: { is_language_model: true, verdict: 'likely_safe', verdict_confidence: 0.95, verdict_reason: 'This is a legitimate marketing email.' },
  final_assessment: { classification: 'suspicious', risk_level: 'moderate', risk_score: 0.55, steps: [], explanation: 'Suspicious.' },
} as unknown as AnalysisResponse;

describe('key reasons', () => {
  it('never gives the AI calling it legitimate as the reason a result is Suspicious', () => {
    const reasons = keyReasons(report);
    expect(reasons.some(item => item.includes('legitimate marketing email'))).toBe(false);
    expect(reasons[0]).toMatch(/wording resembles .* scored 86 .* no specific warning sign/);
    expect(reasons.some(item => item.includes("AI alone can't lower"))).toBe(true);
  });

  it('gives the AI reason when it agrees with the result', () => {
    const safe = { ...report, classification: 'likely_safe', unified_risk: { ...report.unified_risk, components: [] } } as unknown as AnalysisResponse;
    expect(keyReasons(safe)).toContain('This is a legitimate marketing email.');
  });
});

describe('readings', () => {
  it("shows every check's own number, uncapped", () => {
    const items = Object.fromEntries(readings(report).map(item => [item.name, item.value]));
    expect(items['Wording model']).toBe('86/100');
    expect(items['Scam rules']).toBe('none found');
    expect(items['AI reading']).toBe('safe · 95% sure');
  });
});
