import type { AnalysisResponse, Benchmark, RiskLevel } from '../types';

export const MODULE_ORDER = ['text', 'url'] as const;

export const MODULE_NAMES: Record<string, string> = {
  text: 'Text',
  url: 'Link',
};

export const RISK_LEVELS: RiskLevel[] = ['critical', 'high', 'moderate', 'low', 'inconclusive'];

export const STATUS_WORDS: Record<string, string> = {
  complete: 'Ran',
  unavailable: "Didn't run",
  not_applicable: 'Not needed',
};

/** A score out of 100, from the API's 0 to 1. A null score means nothing was measured. It must never read as zero. */
export function scoreText(value: number | null | undefined): string {
  return value == null ? 'No score' : (value * 100).toFixed(2);
}

export function confidenceText(value: number | null | undefined): string {
  return value == null ? 'Confidence not measured' : `Confidence ${value.toFixed(2)}`;
}

/** Evidence times are shown in UTC so that two people reading one report see the same time. */
export function utc(value: string | null | undefined): string {
  if (!value) return 'No date';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.toLocaleString('en-GB', {
    day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC',
  })} UTC`;
}

export function words(value: string | null | undefined): string {
  if (!value) return 'Unknown';
  const text = value.replaceAll('_', ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Phrases the text rules quoted, such as 'urgent', so they can be marked in the claim. */
export function quotedPhrases(evidence: string[]): string[] {
  const found = new Set<string>();
  for (const line of evidence) {
    for (const match of line.matchAll(/'([^']{2,80})'/g)) found.add(match[1].toLowerCase());
  }
  return [...found];
}

/** Splits text around the phrases. The result is rendered as text, so nothing can inject markup. */
export function markPhrases(text: string, phrases: string[]): { text: string; marked: boolean }[] {
  if (!phrases.length) return [{ text, marked: false }];
  const escaped = [...phrases]
    .sort((a, b) => b.length - a.length)
    .map(phrase => phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const pattern = new RegExp(`(${escaped.join('|')})`, 'gi');
  return text
    .split(pattern)
    .filter(Boolean)
    .map(part => ({ text: part, marked: phrases.includes(part.toLowerCase()) }));
}

export function benchmarkSentence(benchmark: Benchmark | null | undefined): string {
  if (!benchmark) return 'Not measured';
  if (benchmark.summary) return benchmark.results_file ? `${benchmark.summary} See ${benchmark.results_file}.` : benchmark.summary;
  if (benchmark.results_file && !benchmark.n_fake) return `Measured once on one public set, not for this kind of audio in general. See ${benchmark.results_file}.`;
  const parts: string[] = [];
  if (benchmark.n_fake) parts.push(`Flagged ${benchmark.flagged_fake ?? 0} of ${benchmark.n_fake} fakes`);
  if (benchmark.n_real) parts.push(`wrongly flagged ${benchmark.flagged_real ?? 0} of ${benchmark.n_real} real images`);
  if (benchmark.auc != null) parts.push(`AUC ${benchmark.auc}`);
  return parts.length ? `${parts.join(', ')}, on the benchmark's test set only.` : 'Measured. See the results file.';
}

export function asLines(value: string | string[] | null | undefined): string[] {
  if (Array.isArray(value)) return value;
  return value ? [value] : [];
}

export function downloadFile(name: string, content: string, type: string): void {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

const TRUST_MODULES = ['text', 'url'] as const;

/** A neutral midpoint, not a measurement. No check here can show that content is genuine. */
export const NEUTRAL_TRUST = 50;
// The same levels the API's risk result uses.
const RISK_CEILING: Partial<Record<RiskLevel, number>> = { moderate: 40, high: 25, critical: 25 };

export interface Trust {
  score: number | null;
  words: string;
  strongest: { name: string; value: number } | null;
  counted: { name: string; value: number }[];
  /** The checks' own figure was higher, and the midpoint held it down. */
  capped: boolean;
  /** The overall risk result lowered the score, rather than the strongest signal. */
  fromOverallRisk: boolean;
}

/**
 * 100 minus the strongest warning signal from the checks that looked at the content, and never above
 * the midpoint unless the server says a link has positive evidence behind it: finding no warning isn't
 * evidence that content is genuine. It's null when nothing was measured, and is never filled in.
 */
export function trustScore(report: AnalysisResponse): Trust {
  // The server's figure counts only measured signals. The fallback below is for a report without one.
  const unified = report.unified_risk;
  if (unified) {
    const scored = unified.components.filter(item => item.counted && item.score != null).map(item => ({ name: item.label, value: item.score as number }));
    const strongest = scored.length ? scored.reduce((top, item) => (item.value > top.value ? item : top)) : null;
    const value = unified.trust_score;
    const words = value == null
      ? 'No trust score'
      : value > NEUTRAL_TRUST ? 'Looks legitimate so far' : value === NEUTRAL_TRUST ? 'Inconclusive: not enough evidence' : value > 25 ? 'Some warning signs' : 'Warning signs found: a person should review this';
    return { score: value, words, strongest, counted: scored, capped: value === NEUTRAL_TRUST, fromOverallRisk: false };
  }
  const counted = TRUST_MODULES.flatMap(key => {
    const module = report.modules?.[key];
    return module?.status === 'complete' && module.score != null ? [{ name: MODULE_NAMES[key], value: module.score }] : [];
  });
  if (!counted.length) {
    return { score: null, words: 'No trust score', strongest: null, counted, capped: false, fromOverallRisk: false };
  }
  const strongest = counted.reduce((top, item) => (item.value > top.value ? item : top));
  const measured = Math.round((1 - strongest.value) * 10000) / 100;
  const ceiling = RISK_CEILING[report.overall_risk] ?? NEUTRAL_TRUST;
  const score = Math.min(measured, NEUTRAL_TRUST, ceiling);
  const words = score >= NEUTRAL_TRUST
    ? 'Inconclusive: not enough evidence'
    : score > 25 ? 'Some warning signs' : 'Warning signs found: a person should review this';
  return { score, words, strongest, counted, capped: measured > NEUTRAL_TRUST, fromOverallRisk: ceiling < Math.min(measured, NEUTRAL_TRUST) };
}
