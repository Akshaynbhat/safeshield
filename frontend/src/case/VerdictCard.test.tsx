import { describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { plainVerdict, scoreCaveat } from './VerdictCard';

describe('plain verdict', () => {
  it('warns about a dangerous link in plain words', () => {
    const plain = plainVerdict({ overall_risk: 'high', modules: {}, claims: [], link_analysis: { signs: [{ sign: 'x', strength: 'strong', why: 'Lookalike.' }] }, unified_risk: { components: [{ name: 'link', counted: true, score: 0.7 }] } } as unknown as AnalysisResponse);
    expect(plain.label).toBe('Likely dangerous link');
    expect(plain.action).toContain("Don't open this link");
  });

  it('never reads an inconclusive result as safe', () => {
    const plain = plainVerdict({ overall_risk: 'inconclusive', modules: {}, claims: [], unified_risk: { components: [{ name: 'scam', counted: true, score: 0.29 }] } } as unknown as AnalysisResponse);
    expect(plain.tone).toBe('careful');
    expect(plain.label).toBe('Needs a closer look');
  });
});

describe('score caveat', () => {
  it('sits beside any scam or link score and says it is a triage score, not a chance', () => {
    const text = scoreCaveat([{ label: 'Scam risk out of 100' }]);
    expect(text).toContain('Triage');
    expect(text).toContain("aren't the chance");
    expect(scoreCaveat([{ label: 'Link risk out of 100 (not calibrated)' }])).toBe(text);
  });

  it('is left out when no risk score is shown', () => {
    expect(scoreCaveat([{ label: 'Evidence score out of 100' }])).toBeNull();
    expect(scoreCaveat([])).toBeNull();
  });
});
