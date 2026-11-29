import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { headline, scoreTiles } from './headline';

type Part = { name: string; score: number | null; counted?: boolean };

function report(risk: string, parts: Part[]): AnalysisResponse {
  return {
    case_id: 'x',
    overall_risk: risk,
    modules: {},
    claims: [],
    unified_risk: {
      level: risk,
      trust_score: 20,
      trust_note: '',
      components: parts.map(part => ({ name: part.name, label: part.name, status: 'complete', counted: part.counted ?? true, score: part.score, weight: 1, evidence: [] })),
    },
  } as unknown as AnalysisResponse;
}

const extension = readFileSync(resolve(__dirname, '../../../extension/verdict.js'), 'utf-8');
const extensionHeadline = new Function(`${extension}; return trustfeedHeadline;`)() as (r: AnalysisResponse) => ReturnType<typeof headline>;

const cases: [string, AnalysisResponse, string, string][] = [
  ['a likely scam', report('high', [{ name: 'scam', score: 0.8 }]), 'fake', 'Likely scam'],
  ['a dangerous link', report('high', [{ name: 'link', score: 0.7 }]), 'fake', 'Likely dangerous link'],
  ['several components flagged', report('critical', [{ name: 'scam', score: 0.9 }, { name: 'link', score: 0.95 }]), 'fake', 'A suspicious link and scam warning signs found'],
  // Three classes only: a result that couldn't be finished is never Safe, and reads as needing a closer look.
  ['inconclusive with nothing flagged', report('inconclusive', [{ name: 'scam', score: 0 }]), 'careful', 'Needs a closer look'],
  ['moderate scam only', report('moderate', [{ name: 'scam', score: 0.4 }]), 'careful', 'Possible scam: warning signs found'],
  ['low with nothing flagged', report('low', [{ name: 'scam', score: 0.02 }]), 'real', 'No warning signs found'],
];

describe('headline', () => {
  it.each(cases)('%s', (_name, input, tone, label) => {
    expect(headline(input)).toMatchObject({ tone, label });
  });

  it.each(cases)('the extension agrees: %s', (_name, input) => {
    expect(extensionHeadline(input)).toEqual(headline(input));
  });

  it('never flags a part that was not counted', () => {
    const result = headline(report('high', [{ name: 'link', score: 0.9, counted: false }, { name: 'scam', score: 0.7 }]));
    expect(result.flagged).toEqual(['scam']);
  });
});

const extensionScores = new Function(`${extension}; return trustfeedScores;`)() as typeof scoreTiles;
const scam = (input: AnalysisResponse) => ({ ...input, scam_analysis: { score_basis: 'finetuned' } }) as unknown as AnalysisResponse;
const link = (input: AnalysisResponse) => ({ ...input, link_analysis: { signs: [] } }) as unknown as AnalysisResponse;

const scores: [string, AnalysisResponse, string[]][] = [
  ['a scam shows its scam risk and no evidence score', scam(report('critical', [{ name: 'scam', score: 0.99 }])), ['99 Scam risk out of 100']],
  ['rules alone are named', report('moderate', [{ name: 'scam', score: 0.4 }]), ['40 Scam risk out of 100 (rules only)']],
  ['a message with a risky link shows both', scam(link(report('critical', [{ name: 'scam', score: 0.93 }, { name: 'link', score: 0.7 }]))), ['93 Scam risk out of 100', '70 Link risk out of 100 (not calibrated)']],
  ['a risky link alone', link(report('high', [{ name: 'link', score: 0.7 }])), ['70 Link risk out of 100 (not calibrated)']],
  ["a link that can't be judged has no figure", link(report('inconclusive', [{ name: 'link', score: 0 }])), []],
];

describe('score tiles', () => {
  it.each(scores)('%s', (_name, input, shown) => {
    expect(scoreTiles(input).map(tile => `${tile.value} ${tile.label}`)).toEqual(shown);
    expect(extensionScores(input)).toEqual(scoreTiles(input));
  });
});
