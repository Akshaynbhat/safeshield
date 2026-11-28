import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { utc } from '../lib/format';
import type { AnalysisResponse, Classification, MyFeedback } from '../types';
import { CLASS_TONE, CLASS_WORDS } from '../ui/charts';
import { Problem } from '../ui/ui';

/** The final AI assessment, then each component's own output, kept apart so neither is mistaken for the other. */
export function AssessmentPanel({ report }: { report: AnalysisResponse }) {
  const final = report.final_assessment;
  if (!final) return null;
  const scam = report.scam_analysis;
  const link = report.link_analysis;
  const context = report.contextual_analysis;
  return (
    <section className="assessment" aria-label="AI assessment">
      <header className="assessment-head">
        <h2><span className={`class-tag tone-${CLASS_TONE[final.classification]}`}>{CLASS_WORDS[final.classification]}</span>
          <span className={`risk risk-${final.risk_level}`}>{final.risk_level}</span>
          <span className="assessment-score">Score {final.risk_score == null ? '–' : Math.round(final.risk_score * 100)} / 100</span></h2>
        <p className="fineprint">AI-generated result · {utc(report.created_at)}</p>
        <p>{final.explanation}</p>
      </header>
      <details className="assessment-steps" open>
        <summary>How the result was reached</summary>
        <ol>{final.steps.map(step => <li key={step.stage} className={step.changed_level ? 'changed' : undefined}><b>{step.stage}.</b> {step.outcome}</li>)}</ol>
      </details>
      <div className="component-grid">
        <div className="component"><h3>Message model</h3>
          {scam ? <p>{scam.score_basis && scam.score_basis !== 'rule_points'
            ? `Scam score ${Math.round((scam.scam_score ?? 0) * 100)} / 100 (${scam.model_id || 'model'}).`
            : `Didn't run: ${scam.model_reason || 'unavailable'}. Only the rules read the wording.`}</p> : <p>No text was submitted.</p>}
        </div>
        <div className="component"><h3>Rules</h3>
          {scam?.signs.length ? <ul>{scam.signs.map(sign => <li key={sign.sign}>{sign.why} <q>{sign.quote}</q></li>)}</ul> : <p>No rule fired.</p>}
        </div>
        <div className="component"><h3>Link</h3>
          {link ? <p>{link.requested_host}: {link.assessment.replaceAll('_', ' ')}.{link.signs.filter(sign => sign.strength !== 'context').map(sign => ` ${sign.why}`).join('')}</p> : <p>No link.</p>}
        </div>
        <div className="component"><h3>Text from images (OCR)</h3><p>Not applicable: this service checks typed text and links only.</p></div>
        <div className="component"><h3>Contextual reading</h3>
          {context ? <>
            <p>{context.is_language_model ? context.model : 'Local rules, not a language model'}. Intent: {context.intent.replaceAll('_', ' ')}. Evidence {context.evidence_sufficiency}.</p>
            {context.suspicious_indicators.length > 0 && <ul>{context.suspicious_indicators.map(item => <li key={item.kind}>{item.detail}</li>)}</ul>}
            {context.legitimate_indicators.length > 0 && <p className="fineprint">Ordinary: {context.legitimate_indicators.map(item => item.detail).join(' ')}</p>}
          </> : <p>Not run.</p>}
        </div>
        <div className="component"><h3>Secondary analysis</h3>
          {final.secondary.triggered ? <>
            <p>Ran because: {final.secondary.triggers.join(' ')}</p>
            {final.secondary.findings.length > 0 && <ul>{final.secondary.findings.map(item => <li key={item}>{item}</li>)}</ul>}
            <p className="fineprint">Outcome: {final.secondary.resolution}.</p>
          </> : <p>Not needed: the first pass was clear.</p>}
        </div>
      </div>
      {final.uncertainty.length > 0 && <div className="uncertainty"><h3>What this can't tell you</h3><ul>{final.uncertainty.map(item => <li key={item}>{item}</li>)}</ul></div>}
      <p className="fineprint">Model {final.model_version || 'unknown'} · case <span className="mono">{report.case_id}</span></p>
    </section>
  );
}

const VERDICT_NAMES: Record<string, string> = { likely_safe: 'likely safe', suspicious: 'suspicious', potentially_fraudulent: 'potentially fraudulent' };
const LEVEL_NAMES: Record<string, string> = { low: 'Likely safe', moderate: 'Suspicious', high: 'Fraudulent', critical: 'Fraudulent' };

/** The contextual AI's own reading: its verdict, confidence and reason, and the administrator-verified examples it saw. */
export function ContextualReading({ report }: { report: AnalysisResponse }) {
  const context = report.contextual_analysis;
  if (!context) return <p>No contextual reading was made for this check.</p>;
  if (!context.is_language_model) {
    return (
      <div className="steps-body">
        <p>The contextual AI didn't read this one, so only the app's own rules gave a reading. {context.reason || ''}</p>
        <p className="fineprint">Intent the rules saw: {context.intent.replaceAll('_', ' ')}.</p>
      </div>
    );
  }
  const examples = context.examples || [];
  return (
    <div className="steps-body">
      <p className="ai-verdict">
        <strong>{context.model}</strong> read it as <strong>{VERDICT_NAMES[context.verdict || ''] || 'unclear'}</strong>
        {context.verdict_confidence != null && <> ({Math.round(context.verdict_confidence * 100)}% confident)</>}.
      </p>
      {context.verdict_reason && <p>{context.verdict_reason}</p>}
      <dl className="facts">
        <div><dt>What it asks of you</dt><dd>{context.intent.replaceAll('_', ' ')}</dd></div>
        <div><dt>Evidence</dt><dd>{context.evidence_sufficiency}</dd></div>
        <div><dt>Uncertainty</dt><dd>{context.uncertainty}</dd></div>
        <div><dt>Verified examples used</dt><dd>{examples.length
          ? examples.map(item => `${LEVEL_NAMES[item.label_level] || item.label_level} (${Math.round(item.similarity * 100)}% alike)`).join(', ')
          : 'None close yet'}</dd></div>
      </dl>
      {context.suspicious_indicators.length > 0 && <><h3>Warning signs it noticed</h3><ul className="plain-list">{context.suspicious_indicators.map(item => <li key={`${item.kind}-${item.detail}`}>{item.detail}</li>)}</ul></>}
      {context.legitimate_indicators.length > 0 && <><h3>Ordinary signs</h3><ul className="plain-list">{context.legitimate_indicators.map(item => <li key={`${item.kind}-${item.detail}`}>{item.detail}</li>)}</ul></>}
      {context.injection_suspected && <p className="flag-text">The message seems written to steer an automated reader, which is itself a warning sign.</p>}
      <p className="fineprint">{context.limitations.join(' ')}</p>
    </div>
  );
}

/** An administrator's verified decision, shown apart from the AI result, never in its place. */
export function VerifiedCorrection({ report }: { report: AnalysisResponse }) {
  const review = report.review;
  if (!review?.published) return null;
  const label = review.final_classification ? CLASS_WORDS[review.final_classification] : review.final_risk;
  return (
    <section className={`verified verified-${review.status}`} aria-label="Administrator-verified decision">
      <p className="plain-kicker">Administrator-verified {review.status === 'corrected' ? 'correction' : 'decision'}</p>
      <p><strong>{label}</strong>{review.reviewed_at && <span className="fineprint"> · verified {utc(review.reviewed_at)}</span>}</p>
      <p>{review.message}</p>
      <p className="fineprint">The AI-generated result above is kept as it was.</p>
    </section>
  );
}

const CHOICES: Classification[] = ['likely_safe', 'suspicious', 'potentially_fraudulent'];

/** Correct or incorrect, with an optional suggestion, explanation and evidence. It goes to an administrator, nowhere else. */
export function FeedbackPanel({ report, signedIn }: { report: AnalysisResponse; signedIn: boolean }) {
  const [mine, setMine] = useState<MyFeedback | null | undefined>(undefined);
  const [error, setError] = useState('');
  const [verdict, setVerdict] = useState<'correct' | 'incorrect' | ''>('');
  const [suggested, setSuggested] = useState('');
  const [explanation, setExplanation] = useState('');
  const [evidence, setEvidence] = useState('');
  const [more, setMore] = useState('');
  const [busy, setBusy] = useState(false);
  const own = report.classification || report.final_assessment?.classification;

  useEffect(() => {
    if (!signedIn) { setMine(null); return undefined; }
    let live = true;
    api.getMyFeedback(report.case_id).then(data => { if (live) setMine(data.feedback); }).catch(problem => { if (live) { setMine(null); setError(problem.message); } });
    return () => { live = false; };
  }, [report.case_id, signedIn]);

  if (!signedIn) return <section className="feedback-panel"><h2>Is this result right?</h2><p>Sign in to give feedback on your own results.</p></section>;
  if (mine === undefined) return null;

  async function send() {
    setBusy(true);
    setError('');
    try {
      const body = verdict === 'incorrect'
        ? { verdict, suggested_classification: suggested || null, explanation: explanation || null, evidence: evidence || null }
        : { verdict, explanation: explanation || null };
      setMine((await api.giveFeedback(report.case_id, body)).feedback);
    } catch (problem) { setError((problem as Error).message); } finally { setBusy(false); }
  }
  async function addMore() {
    setBusy(true);
    setError('');
    try { setMine((await api.addFeedbackInfo(report.case_id, more)).feedback); setMore(''); } catch (problem) { setError((problem as Error).message); } finally { setBusy(false); }
  }

  if (mine) {
    return (
      <section className="feedback-panel" aria-label="Your feedback">
        <h2>Your feedback</h2>
        <p>You said this result was <strong>{mine.verdict}</strong>{mine.suggested_classification && <> and suggested <strong>{CLASS_WORDS[mine.suggested_classification]}</strong></>}. Status: <strong>{mine.status_label}</strong>.</p>
        {mine.explanation && <p className="fineprint">Your note: {mine.explanation}</p>}
        {mine.messages.map(message => <p key={message.created_at + message.body} className={message.author_role === 'admin' ? 'attention' : 'fineprint'}>{message.author_role === 'admin' ? 'Administrator' : 'You'}: {message.body}</p>)}
        {(mine.status === 'PENDING_REVIEW' || mine.status === 'UNDER_REVIEW') && (
          <form onSubmit={event => { event.preventDefault(); if (more.trim()) addMore(); }} className="feedback-more">
            <label className="field">{mine.info_requested ? 'The administrator asked for more information' : 'Add information (optional)'}
              <textarea value={more} onChange={event => setMore(event.target.value)} rows={2} maxLength={4000} />
            </label>
            <button type="submit" className="button button-small" disabled={busy || !more.trim()}>Send</button>
          </form>
        )}
        {error && <Problem>{error}</Problem>}
        <p className="fineprint">{mine.note}</p>
      </section>
    );
  }
  return (
    <section className="feedback-panel" aria-label="Give feedback">
      <h2>Is this result right?</h2>
      <div className="chips" role="group" aria-label="Your verdict">
        <button type="button" aria-pressed={verdict === 'correct'} onClick={() => setVerdict('correct')}>This result is correct</button>
        <button type="button" aria-pressed={verdict === 'incorrect'} onClick={() => setVerdict('incorrect')}>This result is incorrect</button>
      </div>
      {verdict === 'incorrect' && (
        <label className="select-field">What should it be? (optional)
          <select value={suggested} onChange={event => setSuggested(event.target.value)}>
            <option value="">Not sure</option>
            {CHOICES.filter(choice => choice !== own).map(choice => <option key={choice} value={choice}>{CLASS_WORDS[choice]}</option>)}
          </select>
        </label>
      )}
      {verdict && <label className="field">Why? (optional)<textarea value={explanation} onChange={event => setExplanation(event.target.value)} rows={2} maxLength={2000} /></label>}
      {verdict === 'incorrect' && <label className="field">Evidence (optional), such as where the real message came from<textarea value={evidence} onChange={event => setEvidence(event.target.value)} rows={2} maxLength={4000} /></label>}
      {verdict && <button type="button" className="button button-primary" disabled={busy} onClick={send}>{busy ? 'Sending' : 'Send for verification'}</button>}
      {error && <Problem>{error}</Problem>}
      <p className="fineprint">An administrator checks feedback. It doesn't change this result or the model.</p>
    </section>
  );
}
