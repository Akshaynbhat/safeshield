import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { reviewWords } from '../case/ReviewNotice';
import { RISK_LEVELS, utc } from '../lib/format';
import { caseHref, go } from '../lib/route';
import type { FeedbackRecord, QueueItem, ReviewCase, RiskLevel } from '../types';
import { Loading, Problem, Section, Unknown } from '../ui/ui';

const QUEUES: [string, string[], string][] = [
  ['open', ['pending', 'needs_evidence'], 'Waiting'],
  ['done', ['approved', 'corrected', 'uncertain'], 'Decided'],
];
const CATEGORIES = ['', 'legitimate', 'spam_marketing', 'phishing', 'smishing', 'financial_fraud', 'social_engineering', 'uncertain'];
const DECIDED_LEVELS: RiskLevel[] = ['low', 'moderate', 'high', 'critical'];

function Queue({ selected, refresh }: { selected: string; refresh: number }) {
  const [which, setWhich] = useState('open');
  const [risk, setRisk] = useState<RiskLevel | ''>('');
  const [items, setItems] = useState<QueueItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    setItems(null);
    api.getReviewQueue(QUEUES.find(([key]) => key === which)![1], risk)
      .then(data => { if (live) { setItems(data.cases); setTotal(data.total); } })
      .catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
  }, [which, risk, refresh]);
  return (
    <div className="review-queue">
      <div className="chips" role="group" aria-label="Which cases">
        {QUEUES.map(([key, , name]) => <button key={key} type="button" aria-pressed={which === key} onClick={() => setWhich(key)}>{name}</button>)}
      </div>
      <div className="chips" role="group" aria-label="Filter by automated level">
        <button type="button" aria-pressed={risk === ''} onClick={() => setRisk('')}>Any level</button>
        {RISK_LEVELS.map(level => <button key={level} type="button" className={`chip-${level}`} aria-pressed={risk === level} onClick={() => setRisk(level)}>{level}</button>)}
      </div>
      {error && <Problem>{error}</Problem>}
      {!items && !error && <Loading>Opening the queue</Loading>}
      {items && (items.length ? (
        <ol className="queue-list">
          {items.map(item => (
            <li key={item.case_id} aria-current={item.case_id === selected ? 'true' : undefined}>
              <a href={`#/review/${encodeURIComponent(item.case_id)}`}>
                <span className={`risk risk-${item.overall_risk}`}>{item.overall_risk}</span>
                <span className="queue-summary">{item.summary}</span>
                <small>{reviewWords(item.status)} · {utc(item.created_at)}{item.duplicates ? ` · ${item.duplicates} duplicate(s)` : ''}{item.is_replay ? ' · replay' : ''}</small>
              </a>
            </li>
          ))}
        </ol>
      ) : <Unknown title="Nothing here">No cases match.</Unknown>)}
      {items && <p className="fineprint">{items.length} of {total}, oldest first.</p>}
    </div>
  );
}

function Decision({ data, onDone }: { data: ReviewCase; onDone: () => void }) {
  const original = data.case.overall_risk;
  const [action, setAction] = useState('approve');
  const [finalRisk, setFinalRisk] = useState<RiskLevel>(original === 'low' ? 'high' : 'low');
  const [reason, setReason] = useState('');
  const [note, setNote] = useState('');
  const [category, setCategory] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  if (data.submitted_by_you) return <Problem>You submitted this case, so another reviewer must decide it.</Problem>;
  async function send() {
    setBusy(true);
    setError('');
    try {
      await api.decide(data.case.case_id, {
        action, reason: reason || null, note_to_user: note || null, category: category || null,
        final_risk: action === 'correct' ? finalRisk : null, expected_version: data.case.review?.version ?? 0,
      });
      onDone();
    } catch (problem) {
      setError((problem as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="decision" onSubmit={event => { event.preventDefault(); send(); }}>
      <fieldset>
        <legend>Decision</legend>
        {[['approve', `Approve: keep ${original}`], ['correct', 'Correct the level'], ['uncertain', 'Mark uncertain (Inconclusive)'], ['request_evidence', 'Ask for more information']].map(([value, label]) => (
          <label key={value} className="check"><input type="radio" name="action" value={value} checked={action === value} onChange={() => setAction(value)} />{label}</label>
        ))}
      </fieldset>
      {action === 'correct' && (
        <label className="select-field">Level it should have
          <select value={finalRisk} onChange={event => setFinalRisk(event.target.value as RiskLevel)}>
            {DECIDED_LEVELS.filter(level => level !== original).map(level => <option key={level} value={level}>{level}</option>)}
          </select>
        </label>
      )}
      <label className="field">Reason{action === 'approve' ? ' (optional)' : ''}, for reviewers and audit
        <textarea value={reason} onChange={event => setReason(event.target.value)} rows={3} maxLength={2000} required={action !== 'approve'} />
      </label>
      <label className="field">Note to the submitter (optional)
        <input value={note} onChange={event => setNote(event.target.value)} maxLength={500} />
      </label>
      <label className="select-field">Category for the feedback record (optional)
        <select value={category} onChange={event => setCategory(event.target.value)}>
          {CATEGORIES.map(value => <option key={value} value={value}>{value || 'Not given'}</option>)}
        </select>
      </label>
      {error && <Problem>{error}</Problem>}
      <button type="submit" className="button button-primary" disabled={busy}>{busy ? 'Saving' : 'Record decision'}</button>
      <p className="fineprint">The automated result is kept unchanged. A decision is a person's judgement, not proof, and it doesn't change any model.</p>
    </form>
  );
}

function CaseReview({ caseId, onDecided }: { caseId: string; onDecided: () => void }) {
  const [data, setData] = useState<ReviewCase | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => {
    setData(null);
    setError('');
    api.getReviewCase(caseId).then(setData).catch(problem => setError(problem.message));
  }, [caseId]);
  useEffect(load, [load]);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading>Opening the case</Loading>;
  const report = data.case;
  const context = report.contextual_analysis;
  const scam = report.scam_analysis;
  return (
    <div className="review-case">
      <header className="review-case-head">
        <span className={`risk risk-${report.overall_risk}`}>{report.overall_risk}</span>
        <div>
          <h2>{reviewWords(report.review?.status)}</h2>
          <p>{report.summary}</p>
          <p className="fineprint"><a href={caseHref(report.case_id)}>Open the full automated report</a> · <span className="mono">{report.case_id}</span></p>
        </div>
      </header>
      <Section title="What was submitted" kind="observed">
        {data.submission.text ? <pre className="submitted">{data.submission.text}</pre> : <p className="fineprint">{data.submission.raw_purged_at ? 'The text was removed after the retention period.' : 'No text.'}</p>}
        {data.submission.url && <p>Link: <span className="mono">{data.submission.url}</span> (not opened from here)</p>}
        {data.duplicates.length > 0 && <p>Same message in {data.duplicates.length} other case(s): {data.duplicates.map(other => <a key={other} className="mono" href={`#/review/${encodeURIComponent(other)}`}>{other.slice(0, 8)} </a>)}</p>}
      </Section>
      <Section title="Automated checks" kind="estimate">
        <ul className="review-facts">
          <li>Score {report.unified_risk?.score ?? 'none'}; scam score {scam?.scam_score ?? 'none'} ({scam?.score_basis || 'no text'}); model {scam?.model_id || 'none'}</li>
          {(scam?.signs || []).map(sign => <li key={sign.sign + sign.quote}>Rule, {sign.strength}: {sign.why} <q>{sign.quote}</q></li>)}
          {report.link_analysis && <li>Link {report.link_analysis.requested_host}: {report.link_analysis.assessment.replaceAll('_', ' ')}{report.link_analysis.signs.map(sign => `; ${sign.why}`).join('')}</li>}
          <li>Text read from pictures: none. This project takes typed text and links.</li>
        </ul>
      </Section>
      {context && (
        <Section title={`Contextual reading (${context.is_language_model ? context.model || context.provider : 'local rules, not a language model'})`} kind="estimate" lead="Never scored. It describes the message; it doesn't decide.">
          <p>Intent: <strong>{context.intent.replaceAll('_', ' ')}</strong>. Evidence {context.evidence_sufficiency}; uncertainty {context.uncertainty}.{context.injection_suspected && <strong className="flag-text"> The message seems written to steer an automated check.</strong>}</p>
          {context.admin_attention.map(item => <p key={item} className="attention">{item}</p>)}
          <div className="two-lists">
            <div><h3>Suspicious</h3><ul>{context.suspicious_indicators.map(item => <li key={item.kind}>{item.detail}{item.quote && <> <q>{item.quote}</q></>}</li>)}</ul></div>
            <div><h3>Ordinary</h3><ul>{context.legitimate_indicators.map(item => <li key={item.kind}>{item.detail}{item.quote && <> <q>{item.quote}</q></>}</li>)}</ul></div>
          </div>
          {context.contradictions.length > 0 && <><h3>Where the checks disagree</h3><ul>{context.contradictions.map(item => <li key={item}>{item}</li>)}</ul></>}
          <h3>Not verified</h3><ul>{context.unverified.map(item => <li key={item}>{item}</li>)}</ul>
          {context.reason && <p className="fineprint">{context.reason}</p>}
        </Section>
      )}
      {data.history.length > 0 && (
        <Section title="Decisions so far" kind="observed">
          <ol>{data.history.map(item => <li key={item.id}>{utc(item.created_at)}: {item.action.replaceAll('_', ' ')} → {item.final_risk || 'no level'}{item.correction ? ` (${item.correction.replaceAll('_', ' ')})` : ''}{item.reason ? `. ${item.reason}` : ''}</li>)}</ol>
        </Section>
      )}
      <Decision data={data} onDone={() => { load(); onDecided(); }} />
    </div>
  );
}

function FeedbackList() {
  const [records, setRecords] = useState<FeedbackRecord[] | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => { api.getFeedback().then(data => setRecords(data.records)).catch(problem => setError(problem.message)); }, []);
  useEffect(load, [load]);
  async function move(record: FeedbackRecord, state: string) {
    const reason = window.prompt(`Why move this record to ${state.replaceAll('_', ' ')}?`);
    if (!reason) return;
    try { await api.setFeedbackState(record.id, state, reason); load(); } catch (problem) { setError((problem as Error).message); }
  }
  if (!records) return error ? <Problem>{error}</Problem> : <Loading>Opening feedback</Loading>;
  return (
    <Section title="Feedback records" lead="Nothing reaches training by itself. A second reviewer approves each record, and flagged records can't be approved.">
      {error && <Problem>{error}</Problem>}
      {records.length ? (
        <div className="table-scroll"><table className="table">
          <thead><tr><th>Label</th><th>Was</th><th>State</th><th>Flags</th><th>Move to</th></tr></thead>
          <tbody>{records.map(record => (
            <tr key={record.id}>
              <td>{record.final_label}{record.category ? ` (${record.category})` : ''}</td>
              <td>{record.original_risk}{record.correction ? `, ${record.correction.replaceAll('_', ' ')}` : ''}</td>
              <td>{record.data_state.replaceAll('_', ' ')}</td>
              <td className="mono">{record.quality_flags.map(flag => flag.split(':')[0]).join(', ') || 'none'}</td>
              <td>{record.data_state === 'reviewed' && <>
                <button type="button" className="text-button" onClick={() => move(record, 'training_approved')}>training</button>{' '}
                <button type="button" className="text-button" onClick={() => move(record, 'evaluation_isolated')}>evaluation</button>{' '}
                <button type="button" className="text-button" onClick={() => move(record, 'rejected')}>reject</button>
              </>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      ) : <p>No feedback yet. Each published decision writes one.</p>}
    </Section>
  );
}

interface Monitoring { awaiting_review: number; decisions: number; correction_rate: number | null; inconclusive_share: number | null; contextual?: { injection_suspected: number } }

function Numbers() {
  const [data, setData] = useState<Monitoring | null>(null);
  useEffect(() => { api.getMonitoring().then(value => setData(value as unknown as Monitoring)).catch(() => setData(null)); }, []);
  if (!data) return null;
  const tiles: [string, string | number][] = [
    ['Awaiting review', data.awaiting_review],
    ['Decisions', data.decisions],
    ['Corrected', data.correction_rate == null ? '–' : `${Math.round(data.correction_rate * 100)}%`],
    ['Inconclusive', data.inconclusive_share == null ? '–' : `${Math.round(data.inconclusive_share * 100)}%`],
    ['Steering attempts', data.contextual?.injection_suspected ?? 0],
  ];
  return (
    <div className="plain-tiles review-tiles">
      {tiles.map(([label, value]) => <div key={label} className="plain-tile"><b>{value}</b><span>{label}</span></div>)}
    </div>
  );
}

export default function Review({ caseId, isAdmin }: { caseId: string; isAdmin: boolean }) {
  const [tick, setTick] = useState(0);
  if (!isAdmin) {
    return <div className="page"><Unknown title="Reviewers only">Sign in with a reviewer account to see the review queue.</Unknown></div>;
  }
  return (
    <div className="page">
      <header className="page-head">
        <h1>Review</h1>
        <p>Every result waits here until a reviewer decides. Submitters see no level, score or finding until then.</p>
      </header>
      <Numbers key={tick} />
      <div className="review-layout">
        <Queue selected={caseId} refresh={tick} />
        <div>
          {caseId
            ? <CaseReview key={caseId} caseId={caseId} onDecided={() => setTick(value => value + 1)} />
            : <Unknown title="Choose a case">Pick one from the queue. <button type="button" className="text-button" onClick={() => go('#/review')}>Refresh</button></Unknown>}
        </div>
      </div>
      <FeedbackList key={`f${tick}`} />
    </div>
  );
}
