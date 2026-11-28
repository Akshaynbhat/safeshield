import { describe, expect, it } from 'vitest';
import { safeHttpUrl } from '../api.js';
import type { AnalysisResponse } from '../types';
import { benchmarkSentence, markPhrases, NEUTRAL_TRUST, quotedPhrases, scoreText, trustScore, utc } from './format';
import { caseHref, parseRoute } from './route';

describe('honest values', () => {
  it('never shows a null score as zero', () => {
    expect(scoreText(null)).toBe('No score');
    expect(scoreText(undefined)).toBe('No score');
    expect(scoreText(0)).toBe('0.00');
  });

  it('reads a null benchmark as not measured', () => {
    expect(benchmarkSentence(null)).toBe('Not measured');
    expect(benchmarkSentence({ n_fake: 157, flagged_fake: 1, n_real: 75, flagged_real: 1, auc: 0.85 }))
      .toContain('Flagged 1 of 157 fakes');
  });

  it('uses a measured summary where there are no image counts, such as the scam message checks', () => {
    const sentence = benchmarkSentence({ results_file: 'backend/text/evaluation/results/app_real_eval.json', summary: 'Measured on real messages.' });
    expect(sentence).toBe('Measured on real messages. See backend/text/evaluation/results/app_real_eval.json.');
    expect(sentence).not.toContain('audio');
  });

  it('never invents a date', () => {
    expect(utc(null)).toBe('No date');
    expect(utc('not a date')).toBe('not a date');
    expect(utc('2026-01-15T09:00:00Z')).toContain('09:00');
  });
});

describe('untrusted content', () => {
  it('only allows http and https links', () => {
    expect(safeHttpUrl('javascript:alert(1)')).toBeNull();
    expect(safeHttpUrl('data:text/html,x')).toBeNull();
    expect(safeHttpUrl('not a url')).toBeNull();
    expect(safeHttpUrl(null)).toBeNull();
    expect(safeHttpUrl('https://example.org/a')).toBe('https://example.org/a');
  });

  it('marks the quoted rule phrases without changing the text', () => {
    const phrases = quotedPhrases(["Urgency language detected: 'share before'", "Suppression: 'officials are (hiding)'"]);
    const parts = markPhrases('Please SHARE BEFORE it goes. officials are (hiding) it', phrases);
    expect(parts.map(part => part.text).join('')).toBe('Please SHARE BEFORE it goes. officials are (hiding) it');
    expect(parts.filter(part => part.marked).map(part => part.text)).toEqual(['SHARE BEFORE', 'officials are (hiding)']);
  });

});

describe('routes', () => {
  it('opens a case tab and survives odd ids', () => {
    expect(parseRoute('#/case/abc-1/text')).toEqual({ page: 'case', caseId: 'abc-1', tab: 'text' });
    expect(parseRoute(caseHref('a/b'))).toEqual({ page: 'case', caseId: 'a/b', tab: 'findings' });
    expect(parseRoute('#/nothing')).toEqual({ page: 'home' });
  });
});

describe('trust score', () => {
  const report = (modules: Record<string, [string, number | null]>) => ({
    modules: Object.fromEntries(Object.entries(modules).map(([key, [status, score]]) => [key, { status, score, confidence: null, evidence: [], limitations: [] }])),
  }) as unknown as AnalysisResponse;

  it('uses the strongest warning from checks on the content', () => {
    const trust = trustScore(report({ url: ['complete', 0.28], text: ['complete', 0.7] }));
    expect(trust.score).toBe(30);
    expect(trust.strongest?.name).toBe('Text');
    expect(trust.words).toBe('Some warning signs');
  });

  it('never raises a score because of the overall risk', () => {
    const trust = trustScore({ ...report({ text: ['complete', 0.9] }), overall_risk: 'low' } as AnalysisResponse);
    expect(trust.score).toBe(10);
  });

  it('gives no score rather than a high one when nothing measured the content', () => {
    expect(trustScore(report({ url: ['unavailable', null] })).score).toBeNull();
  });

  it('counts a real zero, which still stops at the midpoint', () => {
    const trust = trustScore(report({ url: ['complete', 0] }));
    expect(trust.score).toBe(NEUTRAL_TRUST);
    expect(trust.counted).toEqual([{ name: 'Link', value: 0 }]);
  });
});
