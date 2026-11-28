import type { AnalysisResponse, RiskComponent } from '../types';

/**
 * The headline comes from the risk components that were actually flagged, never from which
 * modules merely ran.
 *
 * extension/verdict.js holds the same rules for the browser extension; headline.test.ts checks
 * that both give the same answer on the same reports.
 */
export type Tone = 'fake' | 'careful' | 'unknown' | 'real';
export type Headline = { tone: Tone; label: string; flagged: string[] };

// A counted component at or above this score moved the level to Moderate or higher on its own.
export const FLAG_LINE = 0.3;

const NAMES: Record<string, string> = { scam: 'scam warning signs', link: 'a suspicious link' };

export function flaggedComponents(report: AnalysisResponse): RiskComponent[] {
  return (report.unified_risk?.components || [])
    .filter(item => item.counted && (item.score ?? 0) >= FLAG_LINE)
    .sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
}

function joinNames(names: string[]): string {
  const words = names.map(name => NAMES[name] || name);
  if (words.length <= 1) return words[0] || '';
  return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

function capital(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function headline(report: AnalysisResponse): Headline {
  const risk = report.overall_risk;
  const flagged = flaggedComponents(report).map(item => item.name);
  if (flagged.length) {
    const tone: Tone = risk === 'critical' || risk === 'high' ? 'fake' : 'careful';
    if (flagged.length === 1 && flagged[0] === 'scam') return { tone, label: tone === 'fake' ? 'Likely scam' : 'Possible scam: warning signs found', flagged };
    if (flagged.length === 1 && flagged[0] === 'link') return { tone, label: tone === 'fake' ? 'Likely dangerous link' : 'Suspicious link', flagged };
    return { tone, label: `${capital(joinNames(flagged))} found`, flagged };
  }
  if (!report.unified_risk) {
    return { tone: risk === 'low' ? 'real' : risk === 'inconclusive' ? 'unknown' : 'careful', label: risk === 'inconclusive' ? "We can't tell" : 'Needs a closer look', flagged };
  }
  if (risk === 'critical' || risk === 'high' || risk === 'moderate') return { tone: 'careful', label: 'Be careful', flagged };
  if (risk === 'low') return { tone: 'real', label: 'No warning signs found', flagged };
  return { tone: 'unknown', label: "We can't tell", flagged };
}

export const SOURCE_WORDS: Record<string, string> = {
  user_text: 'typed text',
  linked_note: 'the note the link opens',
};

/** The scam component as shown to a person: a 0-100 figure and what kind of figure it is. */
export function scamRisk(report: AnalysisResponse): { value: number; rulesOnly: boolean } | null {
  const part = report.unified_risk?.components.find(item => item.name === 'scam' && item.counted);
  if (!part || part.score == null) return null;
  const basis = report.scam_analysis?.score_basis;
  return { value: Math.round(part.score * 100), rulesOnly: !basis || basis === 'rule_points' };
}

export type ScoreTile = { value: string; label: string };

/**
 * The figures beside the headline. Messages and links get risk figures, where higher is worse. The
 * evidence score runs the other way, so it's only shown when neither was checked. A link that raised
 * no flag gets no figure, because a small number would read as "safe".
 *
 * extension/verdict.js holds the same rules.
 */
export function scoreTiles(report: AnalysisResponse): ScoreTile[] {
  const tiles: ScoreTile[] = [];
  const scam = scamRisk(report);
  if (scam) tiles.push({ value: String(scam.value), label: `Scam risk out of 100${scam.rulesOnly ? ' (rules only)' : ''}` });
  const link = flaggedComponents(report).find(item => item.name === 'link');
  if (link) tiles.push({ value: String(Math.round((link.score ?? 0) * 100)), label: 'Link risk out of 100 (not calibrated)' });
  if (!tiles.length && !report.scam_analysis && !report.link_analysis) {
    const evidence = report.unified_risk?.trust_score;
    tiles.push(evidence == null ? { value: 'None', label: 'Evidence score' } : { value: evidence.toFixed(2), label: 'Evidence score out of 100' });
  }
  return tiles;
}
