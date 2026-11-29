import { useState, type ReactNode } from 'react';
import { api } from '../api.js';
import { headline, scamRisk, scoreTiles, SOURCE_WORDS, type Tone } from '../lib/headline';
import type { AnalysisResponse } from '../types';

export type PlainVerdict = { label: string; tone: Tone; why: { good: boolean; text: string }[]; action: string };

const TONE_LABELS: Record<Tone, string> = { fake: 'High risk', careful: 'Be careful', unknown: 'Needs a closer look', real: 'No strong warning signs' };

/** Put what the checks really found into plain words. It adds no finding of its own. */
export function plainVerdict(report: AnalysisResponse): PlainVerdict {
  const { tone, label, flagged } = headline(report);
  const why: PlainVerdict['why'] = [];
  const scam = report.scam_analysis;
  (scam?.signs || []).slice(0, 3).forEach(sign => why.push({
    good: false,
    text: sign.source && sign.source !== 'user_text' ? `${sign.why} (Found in ${SOURCE_WORDS[sign.source] || sign.source}.)` : sign.why,
  }));
  if (scam?.score_basis && scam.score_basis !== 'rule_points') {
    const named = new Set(['strong_rule', 'weak_rule']); // The signs themselves are already listed.
    (scam.factors || []).filter(item => !named.has(item.name) && Math.abs(item.effect) >= 0.3).slice(0, 3)
      .forEach(item => why.push({ good: item.effect < 0, text: `${item.effect < 0 ? 'Lowers' : 'Raises'} the score: ${item.label.charAt(0).toLowerCase()}${item.label.slice(1)}.` }));
  } else if (scam) {
    why.push({ good: false, text: "The scam-message model didn't run, so only the rules were used and this can't be called low risk." });
  }
  const link = report.link_analysis;
  if (link?.notes_site) {
    // A notes or paste site: the address is an ID, and the note decides (29 November 2026).
    why.push(link.note_read
      ? { good: true, text: `The link opens a note on ${link.host_operator || link.requested_host}. The note was read and checked like a message.` }
      : { good: false, text: `The link opens a note on ${link.host_operator || link.requested_host}, which couldn't be read here. Paste the note's text into the message box to check it.` });
  } else if (link?.address_unjudgeable) {
    why.push({ good: false, text: `The link is ${link.host_kind === 'shortener' ? 'a short link that hides where it goes' : `an ID on ${link.host_operator}, where anyone can publish`}, so its address can't be judged.` });
  }
  (report.link_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 3).forEach(sign => why.push({ good: false, text: sign.why }));
  if ((report.extracted_urls || []).length && report.link_analysis) {
    why.push({ good: !report.link_analysis.address_unjudgeable && !flagged.includes('link') && !report.link_analysis.signs.some(sign => sign.strength !== 'context'), text: `The link ${report.link_analysis.requested_host} was found inside the message and checked.` });
  }
  const verdicts = (report.claims || []).map(claim => claim.verdict).filter(verdict => verdict && verdict !== 'unverified');
  const contradicted = verdicts.filter(verdict => verdict === 'contradicted').length;
  if (contradicted) why.push({ good: false, text: `Public sources contradict ${contradicted} statement(s).` });
  else if (verdicts.length) why.push({ good: true, text: `${verdicts.length} statement(s) were compared with public sources, and none was contradicted.` });
  else if (report.claims?.length && !flagged.includes('scam')) why.push({ good: false, text: "We haven't confirmed that any claim in it is true." });

  const isScam = flagged.includes('scam') || report.scam_analysis?.assessment === 'warning_signs_found';
  let action = 'Treat it as unverified, and look for the original source before sharing.';
  if (isScam) action = "Don't pay, share a code or password, or click links in this message.";
  else if (flagged.includes('link')) action = "Don't open this link or enter any details.";
  else if (tone === 'fake') action = "Don't share it until you've checked the original source.";
  else if (tone === 'careful') action = 'Check the original source before you share or rely on it.';
  else if (tone === 'real') action = 'You can look further, but still check any claim before relying on it.';
  return { label, tone, why, action };
}

/** Said beside the figures, not below the buttons, so a score out of 100 isn't read as a percentage chance. */
export function scoreCaveat(tiles: { label: string }[]): string | null {
  if (!tiles.some(tile => tile.label.startsWith('Scam risk') || tile.label.startsWith('Link risk'))) return null;
  return "Triage scores: they rank how worrying this looks, for a person to review. They aren't the chance that it's a scam.";
}

const MARKERS: Record<Tone, [number, number]> = { fake: [3, 30], careful: [30, 48], unknown: [40, 60], real: [65, 97] };

function markerPosition(tone: Tone, score: number | null | undefined): number {
  const [low, high] = MARKERS[tone];
  return Math.max(low, Math.min(high, score ?? (low + high) / 2));
}

export default function VerdictCard({ report }: { report: AnalysisResponse }) {
  const plain = plainVerdict(report);
  const tiles = scoreTiles(report);
  const showsEvidence = tiles.some(tile => tile.label.startsWith('Evidence'));
  const scam = scamRisk(report);
  const advice = report.safety_recommendations || [];
  const caveat = scoreCaveat(tiles);
  return (
    <section className={`plain plain-${plain.tone}`} aria-label="Result">
      <div className="plain-head">
        <div>
          <p className="plain-kicker">{TONE_LABELS[plain.tone]}</p>
          <h2>{plain.label}</h2>
        </div>
        <div className="plain-tiles">
          {tiles.map(tile => (
            <div key={tile.label} className="plain-tile" title={(tile.label.startsWith('Scam') && report.scam_analysis?.score_meaning) || undefined}>
              <b>{tile.value}</b>
              <span>{tile.label}</span>
            </div>
          ))}
          <div className="plain-tile">
            <b className={`risk risk-${report.overall_risk}`}>{report.overall_risk}</b>
            <span>Risk level</span>
          </div>
        </div>
      </div>
      {caveat && <p className="plain-caveat">{caveat}</p>}
      <div className="plain-meter" aria-hidden="true">
        <span className="plain-marker" style={{ left: `${markerPosition(plain.tone, report.unified_risk?.trust_score)}%` }} />
      </div>
      <div className="plain-scale" aria-hidden="true"><span>High risk</span><span>Unclear</span><span>No strong signs</span></div>
      <h3>Why we think this</h3>
      <ul className="plain-why">
        {plain.why.map((item, index) => (
          <li key={index}><span aria-hidden="true">{item.good ? '✓' : '✗'}</span> {item.text}</li>
        ))}
      </ul>
      {advice.length ? (
        <>
          <h3>What to do</h3>
          <ul className="plain-advice">
            {advice.map(item => (
              <li key={item.id} className={`advice advice-${item.priority}`}>
                <strong>{item.action}</strong>
                <span className="fineprint"> Why: {item.because}</span>
              </li>
            ))}
          </ul>
        </>
      ) : <p className="plain-action"><strong>What to do: </strong>{plain.action}</p>}
      <div className="plain-buttons no-print">
        <a className="button" href={api.reportPdfUrl(report.case_id)} download>Download report</a>
      </div>
      <p className="fineprint">
        {scam && report.scam_analysis?.score_meaning ? `Scam risk: ${report.scam_analysis.score_meaning} ` : ''}
        {showsEvidence ? 'A higher evidence score means less sign of a problem. ' : ''}
        These are signals for a person to review, not proof.
      </p>
    </section>
  );
}

/** Keep the technical detail one click away. A chosen tab or printing opens it. */
export function EvidenceFold({ forceOpen, children }: { forceOpen: boolean; children: ReactNode }) {
  const [opened, setOpened] = useState(false);
  const open = forceOpen || opened;
  return (
    <div className="evidence-fold">
      <button type="button" className="button evidence-toggle no-print" aria-expanded={open} disabled={forceOpen} onClick={() => setOpened(!opened)}>
        {open ? 'Full evidence' : 'See full evidence'}
      </button>
      {open && children}
    </div>
  );
}
