import { BadgeCheck, ChevronDown, Link2, MailWarning, MessageSquareWarning, ShieldCheck } from 'lucide-react';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { plainVerdict } from './VerdictCard';
import type { AnalysisResponse, Classification, RiskLevel, SenderCheck } from '../types';

/** What a person reads first: one of the brief's three classes. Older Inconclusive results read Suspicious. */
export const VERDICT_WORDS: Record<Classification, string> = {
  likely_safe: 'Safe',
  suspicious: 'Suspicious',
  potentially_fraudulent: 'Potentially fraudulent',
  inconclusive: 'Suspicious',
};

const STAMP_WORDS: Record<Classification, [string, string?]> = {
  likely_safe: ['SAFE'],
  suspicious: ['SUSPICIOUS'],
  potentially_fraudulent: ['LIKELY', 'FRAUD'],
  inconclusive: ['SUSPICIOUS'],
};

const LEVEL_WORDS: Record<RiskLevel, string> = {
  low: 'Low risk', moderate: 'Medium risk', high: 'High risk', critical: 'Critical risk', inconclusive: 'Medium risk',
};

// The app's own level lines (risk.py): Low below 30, Medium to 60, High to 80, Critical above.
const BANDS: [RiskLevel, number, number][] = [['low', 0, 30], ['moderate', 30, 60], ['high', 60, 80], ['critical', 80, 100]];

export function classOf(report: AnalysisResponse): Classification {
  const found = report.classification || report.final_assessment?.classification || 'suspicious';
  return found === 'inconclusive' ? 'suspicious' : found;
}

function stampDate(value: string | undefined): string {
  const date = value ? new Date(value) : new Date();
  return date.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' }).toUpperCase();
}

/** The signature: every check comes back stamped, like a letter through the post. Decorative; the heading says it in words. */
export function Postmark({ kind, date }: { kind: Classification; date?: string }) {
  const id = useId().replace(/:/g, '');
  const [first, second] = STAMP_WORDS[kind];
  return (
    <svg className={`postmark postmark-${kind}`} viewBox="0 0 200 200" aria-hidden="true" focusable="false">
      <defs>
        <path id={`${id}-top`} d="M 30 100 A 70 70 0 0 1 170 100" />
        <path id={`${id}-bottom`} d="M 26 100 A 74 74 0 0 0 174 100" />
      </defs>
      <circle cx="100" cy="100" r="94" className="postmark-ring" />
      <circle cx="100" cy="100" r="62" className="postmark-ring postmark-ring-inner" />
      <text className="postmark-arc"><textPath href={`#${id}-top`} startOffset="50%" textAnchor="middle">SAFESHIELD · CHECKED</textPath></text>
      <text className="postmark-arc"><textPath href={`#${id}-bottom`} startOffset="50%" textAnchor="middle">{stampDate(date)}</textPath></text>
      <text x="100" y={second ? 96 : 108} className="postmark-word" textAnchor="middle">{first}</text>
      {second && <text x="100" y="126" className="postmark-word" textAnchor="middle">{second}</text>}
    </svg>
  );
}

/** Score out of 100 on the app's own bands, with the level in words so colour never carries it alone. */
/** Counts up to the score once, so the eye lands on it. Under reduced motion it shows the number at once. */
function useCountUp(target: number | null): number | null {
  const [shown, setShown] = useState<number | null>(() => (target == null || !canAnimate() ? target : 0));
  useEffect(() => {
    if (target == null || !canAnimate()) { setShown(target); return undefined; }
    let frame = 0;
    const start = performance.now();
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / 900);
      setShown(Math.round(target * (1 - (1 - t) ** 3)));
      if (t < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [target]);
  return shown;
}

function canAnimate(): boolean {
  return typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function'
    && !(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false);
}

const RANK: Record<RiskLevel, number> = { low: 0, moderate: 1, inconclusive: 1, high: 2, critical: 3 };

/** The band a score falls in on its own, before the decision rules set the level. */
export function bandOf(value: number): RiskLevel {
  return (BANDS.find(([, , to]) => value < to) ?? BANDS[BANDS.length - 1])[0];
}

/** Why the level differs from the band the score alone falls in, or null when they agree. */
export function levelNote(value: number | null, level: RiskLevel): string | null {
  if (value == null) return null;
  const band = bandOf(value);
  if (RANK[level] > RANK[band]) {
    return `The warning signs found add up to ${value}/100, but not every check could vouch for this, so the level is held at ${LEVEL_WORDS[level]} instead of ${LEVEL_WORDS[band]}.`;
  }
  if (RANK[level] < RANK[band]) {
    return `The warning signs add up to ${value}/100, but stronger evidence (such as a confirmed sender or a verified correction) set the level to ${LEVEL_WORDS[level]}.`;
  }
  return null;
}

export function ScoreScale({ score, level }: { score: number | null | undefined; level: RiskLevel }) {
  const value = score == null ? null : Math.round(score * 100);
  const shown = useCountUp(value);
  const note = levelNote(value, level);
  const shownLevel: RiskLevel = level === 'inconclusive' ? 'moderate' : level;
  return (
    <div className="score">
      <p className="score-figure">
        {value == null ? <b>No score</b> : <><b aria-hidden="true">{shown}</b><span className="sr-only">{value}</span><span>/ 100</span></>}
        <em className={`level level-${level}`}>{LEVEL_WORDS[level]}</em>
      </p>
      <div className="score-track" role="img" aria-label={value == null ? 'No risk score: the checks could not measure this.' : `Risk score ${value} out of 100, ${LEVEL_WORDS[level]}.`}>
        {BANDS.map(([band, from, to]) => <span key={band} className={`score-band band-${band}${note && band === shownLevel ? ' is-level' : ''}`} style={{ flexGrow: to - from }} />)}
        {value != null && <i className="score-marker" style={{ left: `${Math.min(99, Math.max(1, shown ?? value))}%` }} />}
      </div>
      <div className="score-legend" aria-hidden="true"><span>Low</span><span>Medium</span><span>High</span><span>Critical</span></div>
      {note && <p className="score-held">{note}</p>}
    </div>
  );
}

/** Every check's own reading, as it came out: model scores out of 100, the AI's verdict and how sure it was. */
export function readings(report: AnalysisResponse): { name: string; value: string; note?: string }[] {
  const out: { name: string; value: string; note?: string }[] = [];
  const pct = (value: number | null | undefined) => (value == null ? null : `${Math.round(value * 100)}`);
  const scam = report.scam_analysis;
  if (scam && scam.scam_score != null && scam.score_basis !== 'rule_points') out.push({ name: 'Wording model', value: `${pct(scam.scam_score)}/100` });
  const signs = (scam?.signs || []).filter(sign => sign.strength !== 'context').length;
  if (scam) out.push({ name: 'Scam rules', value: signs ? `${signs} sign${signs > 1 ? 's' : ''}` : 'none found' });
  const link = report.link_analysis;
  if (link?.url_classifier?.risk_score != null) out.push({ name: 'URL classifier', value: `${pct(link.url_classifier.risk_score)}/100` });
  else if (link?.url_model_score != null) out.push({ name: 'URL model', value: `${pct(link.url_model_score)}/100` });
  if (link) {
    const linkSigns = link.signs.filter(sign => sign.strength !== 'context').length;
    out.push({ name: 'Link rules', value: linkSigns ? `${linkSigns} sign${linkSigns > 1 ? 's' : ''}` : 'none found' });
  }
  if (report.email_analysis?.status === 'complete' && report.email_analysis.risk_score != null) out.push({ name: 'Email model', value: `${pct(report.email_analysis.risk_score)}/100`, note: 'note only' });
  if (report.page_analysis?.status === 'complete' && report.page_analysis.risk_score != null) out.push({ name: 'Page model', value: `${pct(report.page_analysis.risk_score)}/100` });
  const sender = report.sender_check;
  if (sender) out.push({ name: 'Sender', value: sender.authenticated ? 'confirmed' : sender.status === 'ordinary' ? 'not confirmed' : sender.status });
  const ai = report.contextual_analysis;
  if (ai?.is_language_model && ai.verdict) {
    const words: Record<string, string> = { likely_safe: 'safe', suspicious: 'suspicious', potentially_fraudulent: 'fraud' };
    out.push({ name: 'AI reading', value: `${words[ai.verdict] || ai.verdict}${ai.verdict_confidence != null ? ` · ${Math.round(ai.verdict_confidence * 100)}% sure` : ''}` });
  }
  return out;
}

function Readings({ report }: { report: AnalysisResponse }) {
  const items = readings(report);
  if (!items.length) return null;
  return (
    <div className="readings">
      <h2 className="sheet-label">What each check read</h2>
      <ul>{items.map(item => <li key={item.name}><span>{item.name}</span><b>{item.value}</b>{item.note && <small>{item.note}</small>}</li>)}</ul>
    </div>
  );
}

/** At most three reasons, the strongest first, in plain words. Every one comes from a check the user can open below. */
export function keyReasons(report: AnalysisResponse): string[] {
  const out: string[] = [];
  const add = (text: string | null | undefined) => {
    const clean = (text || '').trim();
    if (clean && !out.some(item => item.toLowerCase() === clean.toLowerCase())) out.push(clean);
  };
  const verified = report.final_assessment?.steps.find(step => step.stage === 'Verified memory' && step.changed_level);
  if (verified) add(verified.outcome);
  // Who really sent an email is the first thing to know about it, forged or confirmed.
  const sender = report.sender_check;
  if (sender && ['spoofed', 'impersonation', 'verified'].includes(sender.status)) add(sender.why);
  (report.scam_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 2).forEach(sign => add(sign.why));
  (report.link_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 1).forEach(sign => add(sign.why));
  // The wording model alone, with no specific sign behind it, says so plainly rather than leaving the reasons empty.
  const kind = classOf(report);
  const wording = report.unified_risk?.components.find(item => item.name === 'scam' && item.counted && (item.score || 0) >= 0.3);
  const signsFound = (report.scam_analysis?.signs || []).some(sign => sign.strength !== 'context');
  if (wording && !signsFound && kind !== 'likely_safe') {
    const raw = report.scam_analysis?.scam_score;
    add(`The wording resembles messages the scam model learned from${raw != null ? ` (it scored ${Math.round(raw * 100)} out of 100)` : ''}, but no specific warning sign was found.`);
  }
  // The AI's own reading is a reason only when it points the same way as the result. When it disagrees, say that.
  const context = report.contextual_analysis;
  // When the AI's verdict was set aside because a link came with nothing else to read, its reason isn't a reason for the result.
  const setAside = (report.final_assessment?.steps || []).some(step => step.stage === 'Contextual AI' && step.outcome.includes('a link sent on its own'));
  if (context?.is_language_model && context.verdict_reason && out.length < 3 && !setAside) {
    const aiSafe = context.verdict === 'likely_safe';
    const resultSafe = kind === 'likely_safe';
    if (aiSafe === resultSafe) add(context.verdict_reason);
    else if (aiSafe) add(`The AI reading thought it ${context.verdict_confidence != null ? `was safe (${Math.round(context.verdict_confidence * 100)}% sure)` : 'was safe'}, but the AI alone can't lower a result.`);
  }
  if (out.length < 2) plainVerdict(report).why.filter(item => !item.text.startsWith('Lowers') && !item.text.startsWith('Raises')).forEach(item => add(item.text));
  if (!out.length) add(report.final_assessment?.explanation);
  return out.slice(0, 3);
}

export function nextStep(report: AnalysisResponse): string {
  return report.safety_recommendations?.[0]?.action || plainVerdict(report).action;
}

/** The first thing on a result: stamp, verdict in words, score, two or three reasons, and what to do. */
export function ResultSheet({ report }: { report: AnalysisResponse }) {
  const kind = classOf(report);
  const level = report.final_assessment?.risk_level || report.overall_risk;
  const score = report.final_assessment ? report.final_assessment.risk_score : report.unified_risk?.score;
  const reasons = keyReasons(report);
  return (
    <section className={`sheet sheet-${kind}`} aria-labelledby="verdict-heading">
      <Postmark kind={kind} date={report.created_at} />
      <div className="sheet-body">
        <h1 id="verdict-heading" className="sheet-verdict">{VERDICT_WORDS[kind]}</h1>
        <ScoreScale score={score} level={level} />
        <Readings report={report} />
        <h2 className="sheet-label">Why</h2>
        <ul className="sheet-reasons">{reasons.map(item => <li key={item}>{item}</li>)}</ul>
        <p className="sheet-todo"><ShieldCheck size={20} aria-hidden="true" /><span><strong>What to do: </strong>{nextStep(report)}</span></p>
      </div>
    </section>
  );
}

/** The brief's own outputs, always shown: the suspicious words, quoted, and the link's warning signs. */
export function WarningSigns({ report }: { report: AnalysisResponse }) {
  const phrases = (report.scam_analysis?.signs || []).filter(sign => sign.quote);
  const link = report.link_analysis;
  const linkSigns = (link?.signs || []).filter(sign => sign.strength !== 'context');
  const sender = report.sender_check;
  return (
    <section className={`signs${sender ? ' signs-three' : ''}`} aria-label="Warning signs found">
      {sender && <SenderPart sender={sender} />}
      <div className="signs-part">
        <h2><MessageSquareWarning size={19} aria-hidden="true" />Suspicious words</h2>
        {phrases.length ? (
          <ul className="phrase-list">{phrases.map(sign => (
            <li key={`${sign.sign}-${sign.quote}`}><mark>“{sign.quote}”</mark><span>{sign.why}</span></li>
          ))}</ul>
        ) : <p className="signs-none">{report.scam_analysis ? 'None of the known scam phrases were found.' : 'No message text was checked.'}</p>}
      </div>
      <div className="signs-part">
        <h2><Link2 size={19} aria-hidden="true" />Link signs</h2>
        {link ? (
          <>
            <p className="signs-host">{link.requested_host}</p>
            {linkSigns.length
              ? <ul className="link-signs">{linkSigns.map(sign => <li key={sign.sign}>{sign.why}</li>)}</ul>
              : <p className="signs-none">No warning sign in the address. That alone doesn't make it safe.</p>}
          </>
        ) : <p className="signs-none">No link was found or submitted.</p>}
      </div>
    </section>
  );
}

const SENDER_TITLES: Record<SenderCheck['status'], string> = {
  verified: 'Sender confirmed', spoofed: 'Forged sender', impersonation: 'Fake sender', unconfirmed: 'Sender not confirmed', ordinary: 'Sender',
};

/** Who sent the email: the address, and whether it really is who it claims to be. */
function SenderPart({ sender }: { sender: SenderCheck }) {
  const good = sender.status === 'verified';
  const Icon = good ? BadgeCheck : MailWarning;
  return (
    <div className={`signs-part signs-sender sender-${sender.status}`}>
      <h2><Icon size={19} aria-hidden="true" />{SENDER_TITLES[sender.status]}</h2>
      <p className="signs-host">{sender.display_name ? `${sender.display_name} <${sender.address}>` : sender.address}</p>
      <p>{sender.why}</p>
    </div>
  );
}

/** A labelled row the user opens for more. Closed by default; printing or a linked section opens it. */
export function Disclosure({ title, hint, open: forced = false, children }: { title: string; hint: string; open?: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(forced);
  const id = useId();
  const shown = open || forced;
  return (
    <section className={`more${shown ? ' is-open' : ''}`}>
      <h2>
        <button type="button" aria-expanded={shown} aria-controls={id} onClick={() => setOpen(!shown)}>
          <span className="more-title">{title}<small>{hint}</small></span>
          <span className="more-action">{shown ? 'Hide' : 'Show'}<ChevronDown size={18} aria-hidden="true" /></span>
        </button>
      </h2>
      <div id={id} className="more-body" hidden={!shown}>{shown && children}</div>
    </section>
  );
}

/** How the result was reached, step by step, and what it can't tell. */
export function DecisionSteps({ report }: { report: AnalysisResponse }) {
  const final = report.final_assessment;
  if (!final) return <p>This result was saved before the step-by-step record existed.</p>;
  return (
    <div className="steps-body">
      <p>{final.explanation}</p>
      <ol className="decision-steps">{final.steps.map((step, index) => (
        <li key={`${step.stage}-${index}`} className={step.changed_level ? 'changed' : undefined}><strong>{step.stage}</strong><span>{step.outcome}</span></li>
      ))}</ol>
      {final.uncertainty.length > 0 && (
        <>
          <h3>What this can't tell you</h3>
          <ul className="plain-list">{final.uncertainty.map(item => <li key={item}>{item}</li>)}</ul>
        </>
      )}
    </div>
  );
}
