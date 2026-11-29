import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { AssessmentPanel } from '../case/ResultPanels';
import { RISK_LEVELS, utc } from '../lib/format';
import type { AdminAnalytics, AdminFeedback, AuditEntry, Classification, ResultsPage, ReviewCase, RiskLevel } from '../types';
import { BarList, Card, CLASS_TONE, CLASS_WORDS, DayColumns, FEEDBACK_STATUSES, FEEDBACK_WORDS, Pager, SortHeader, THREE_CLASSES, TYPE_WORDS, words } from '../ui/charts';
import { Loading, Problem, Section, Unknown } from '../ui/ui';
import Evaluation from './Evaluation';
import { useDebounced } from './MyResults';

const SECTIONS: [string, string][] = [['', 'Overview'], ['results', 'All results'], ['feedback', 'Feedback queue'], ['evaluation', 'Evaluation'], ['audit', 'Audit log']];
const percent = (value: number | null | undefined) => (value == null ? '–' : `${(value * 100).toFixed(1)}%`);

function Overview() {
  const [data, setData] = useState<AdminAnalytics | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.adminAnalytics().then(setData).catch(problem => setError(problem.message)); }, []);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading>Counting every result</Loading>;
  const level = data.risk_level;
  return (
    <>
      <div className="stat-cards">
        <Card value={data.total} label="Total submissions" />
        <Card value={data.classification.potentially_fraudulent || 0} label="Scam (potentially fraudulent)" tone="high" />
        <Card value={data.classification.likely_safe || 0} label="Genuine (safe)" tone="low" />
        <Card value={(level.high || 0) + (level.critical || 0)} label="High risk" tone="high" />
        <Card value={level.moderate || 0} label="Moderate (medium) risk" tone="moderate" />
        <Card value={level.low || 0} label="Low risk" tone="low" />
        <Card value={(data.feedback.PENDING_REVIEW || 0) + (data.feedback.UNDER_REVIEW || 0)} label="Feedback awaiting review" />
        <Card value={(data.feedback.APPROVED || 0) + (data.feedback.TRAINING_APPROVED || 0) + (data.feedback.EVALUATION_LOCKED || 0)} label="Approved feedback" />
        <Card value={data.feedback.REJECTED || 0} label="Rejected feedback" />
        <Card value={data.feedback.UNCERTAIN || 0} label="Uncertain" />
        <Card value={data.training_approved_samples} label="Training-approved samples" />
        <Card value={data.deployed_model.registry_active} label="Deployed model" />
      </div>
      <p className="fineprint">Deployed: {data.deployed_model.label}. Audit trail {data.audit_chain.intact ? `intact (${data.audit_chain.entries} entries)` : `BROKEN at entry ${data.audit_chain.broken_at}`}.</p>
      <div className="chart-grid">
        <DayColumns title="Submissions per day" data={data.submissions_per_day} />
        <BarList title="Classification (scam versus genuine)" data={data.classification} labels={CLASS_WORDS} tones={CLASS_TONE} />
        <BarList title="Risk level" data={data.risk_level} tones={{ low: 'low', moderate: 'moderate', high: 'high', critical: 'critical' }} />
        <BarList title="Risk score (tenths)" data={Object.fromEntries((data.risk_score_histogram || []).map(item => [`${item.from.toFixed(1)}–${item.to.toFixed(1)}`, item.count]))} />
        <BarList title="Category" data={data.category || {}} />
        <BarList title="Language (script)" data={data.language || {}} />
        <BarList title="Model version" data={data.model_version || {}} />
        <BarList title="Feedback status" data={data.feedback} labels={FEEDBACK_WORDS} />
        <BarList title="Feedback decisions by day" data={Object.fromEntries(data.feedback_decisions_per_day.map(item => [`${item.date} ${FEEDBACK_WORDS[item.status] || item.status}`, item.count]))} empty="No decisions yet." />
        <BarList title="Administrator actions by day" data={Object.fromEntries(data.admin_activity.map(item => [`${item.date} ${item.actor}`, item.actions]))} empty="No actions yet." />
        <BarList title="Training-approved samples by day" data={Object.fromEntries(data.training_samples_per_day.map(item => [item.date, item.count]))} empty="None approved for training yet." />
      </div>
      <Section title="Model performance, measured independently" kind="estimate" lead="From labelled data the model never trained on. Never from the AI's own predictions, and never from user feedback.">
        {data.model_performance.length ? (
          <div className="table-scroll"><table className="table">
            <thead><tr><th>Source</th><th>n</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positives</th><th>False negatives</th><th>PR-AUC</th><th>Brier / ECE</th></tr></thead>
            <tbody>{data.model_performance.map(entry => (
              <tr key={entry.source}>
                <td>{entry.source}<small>{entry.dataset_version} · {utc(entry.evaluated_at)} · {entry.line}</small><small>{entry.note}</small></td>
                <td>{entry.n ?? '–'}</td><td>{percent(entry.precision)}</td><td>{percent(entry.recall)}</td><td>{entry.f1 ?? '–'}</td>
                <td>{percent(entry.false_positive_rate)}</td><td>{percent(entry.false_negative_rate)}</td><td>{entry.pr_auc ?? '–'}</td>
                <td>{entry.brier ?? '–'} / {entry.ece ?? '–'}</td>
              </tr>
            ))}</tbody>
          </table></div>
        ) : <p>No independent evaluation file was found.</p>}
      </Section>
      <Section title="Administrator-verified corrections" lead={data.verified_corrections.note}>
        <div className="stat-cards">
          <Card value={data.verified_corrections.verified_cases} label="Verified cases" />
          <Card value={data.verified_corrections.ai_result_kept} label="AI result kept" />
          <Card value={data.verified_corrections.ai_result_corrected} label="AI result corrected" />
          <Card value={data.verified_corrections.false_positives_found} label="False alarms found" />
          <Card value={data.verified_corrections.false_negatives_found} label="Missed scams found" />
        </div>
        <p className="fineprint">User feedback counts: {Object.entries(data.feedback_by_verdict).map(([key, value]) => `${value} ${key}`).join(', ') || 'none'}. Unverified feedback is never counted as performance.</p>
      </Section>
    </>
  );
}

const EMPTY = { user: '', classification: '', risk_level: '', submission_type: '', feedback_status: '', verification_status: '', training: '', model_version: '', language: '', category: '', date_from: '', date_to: '' };

function Results() {
  const [filters, setFilters] = useState(EMPTY);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('created_at');
  const [order, setOrder] = useState('desc');
  const [rows, setRows] = useState<ResultsPage | null>(null);
  const [error, setError] = useState('');
  const q = useDebounced(search.trim());
  const textFilter = useDebounced(`${filters.user}|${filters.model_version}|${filters.category}`);
  useEffect(() => {
    let live = true;
    setRows(null);
    api.adminResults({ ...filters, q, page, page_size: 25, sort, order })
      .then(data => { if (live) setRows(data); })
      .catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
    // The free-text filters wait for a pause in typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters.classification, filters.risk_level, filters.submission_type, filters.feedback_status, filters.verification_status, filters.training,
    filters.language, filters.date_from, filters.date_to, textFilter, q, page, sort, order]);
  const set = (key: keyof typeof EMPTY, value: string) => { setFilters(now => ({ ...now, [key]: value })); setPage(1); };
  const select = (key: keyof typeof EMPTY, label: string, options: [string, string][]) => (
    <label className="select-field">{label}
      <select value={filters[key]} onChange={event => set(key, event.target.value)}>
        <option value="">Any</option>
        {options.map(([value, name]) => <option key={value} value={value}>{name}</option>)}
      </select>
    </label>
  );
  const onSort = (field: string) => { setOrder(sort === field && order === 'desc' ? 'asc' : 'desc'); setSort(field); setPage(1); };
  return (
    <>
      <section className="results-filters" aria-label="Filter results">
        <label className="field">User reference<input value={filters.user} onChange={event => set('user', event.target.value)} placeholder="u-…" /></label>
        {select('classification', 'Classification', THREE_CLASSES.map(key => [key, CLASS_WORDS[key]]))}
        {select('risk_level', 'Risk level', RISK_LEVELS.map(level => [level, level]))}
        {select('submission_type', 'Type', ['text', 'url', 'text_and_url'].map(kind => [kind, TYPE_WORDS[kind]]))}
        {select('feedback_status', 'Feedback', FEEDBACK_STATUSES.map(status => [status, FEEDBACK_WORDS[status]]))}
        {select('verification_status', 'Verification', [['unverified', 'Not verified'], ['approved', 'AI result kept'], ['corrected', 'Corrected'], ['uncertain', 'Uncertain'], ['needs_evidence', 'Needs evidence']])}
        {select('training', 'Training eligibility', [['none', 'No verified sample'], ['reviewed', 'Verified, not eligible'], ['training_approved', 'Training approved'], ['evaluation_isolated', 'Evaluation locked'], ['rejected', 'Rejected'], ['withdrawn', 'Withdrawn']])}
        {select('language', 'Language', [['latin', 'Latin script'], ['devanagari', 'Devanagari'], ['other_indian_script', 'Other Indian script'], ['none', 'No text']])}
        <label className="field">Category<input value={filters.category} onChange={event => set('category', event.target.value)} placeholder="e.g. credential_request" /></label>
        <label className="field">Model version<input value={filters.model_version} onChange={event => set('model_version', event.target.value)} /></label>
        <label className="field">From<input type="date" value={filters.date_from} onChange={event => set('date_from', event.target.value)} /></label>
        <label className="field">To<input type="date" value={filters.date_to} onChange={event => set('date_to', event.target.value)} /></label>
        <label className="field results-search">Search<input type="search" value={search} onChange={event => { setSearch(event.target.value); setPage(1); }} placeholder="Words in a message" /></label>
      </section>
      {error && <Problem>{error}</Problem>}
      {!rows && !error && <Loading>Opening results</Loading>}
      {rows && (rows.items.length ? (
        <div className="table-scroll">
          <table className="table table-results">
            <thead><tr>
              <th>Submission</th><th>User</th><th>Type</th>
              <SortHeader label="AI classification" field="classification" sort={sort} order={order} onSort={onSort} />
              <SortHeader label="Score" field="risk_score" sort={sort} order={order} onSort={onSort} />
              <SortHeader label="Level" field="risk_level" sort={sort} order={order} onSort={onSort} />
              <SortHeader label="Submitted" field="created_at" sort={sort} order={order} onSort={onSort} />
              <th>Feedback</th><th>Verification</th><th>Training</th><th aria-label="Open" />
            </tr></thead>
            <tbody>{rows.items.map(item => (
              <tr key={item.case_id}>
                <td><span className="preview">{item.preview || '–'}</span><small className="mono">{item.case_id.slice(0, 8)} · {item.language} · {item.category}</small></td>
                <td className="mono">{item.user}</td>
                <td>{words(TYPE_WORDS, item.submission_type)}</td>
                <td><span className={`class-tag tone-${CLASS_TONE[item.classification]}`}>{CLASS_WORDS[item.classification]}</span></td>
                <td>{item.risk_score == null ? '–' : Math.round(item.risk_score * 100)}</td>
                <td><span className={`risk risk-${item.risk_level}`}>{item.risk_level}</span></td>
                <td>{utc(item.created_at)}</td>
                <td>{words(FEEDBACK_WORDS, item.feedback_status)}</td>
                <td>{item.verification_status ? `${item.verification_status}${item.verified_classification ? `: ${CLASS_WORDS[item.verified_classification]}` : ''}` : 'Not verified'}</td>
                <td>{item.training_state ? item.training_state.replaceAll('_', ' ') : '–'}</td>
                <td><a href={`#/admin/case/${encodeURIComponent(item.case_id)}`}>Inspect</a></td>
              </tr>
            ))}</tbody>
          </table>
          <Pager page={rows.page} pages={rows.pages} total={rows.total} onPage={setPage} />
        </div>
      ) : <Unknown title="No results match">Change or clear the filters.</Unknown>)}
    </>
  );
}

function FeedbackQueue() {
  const [which, setWhich] = useState<'open' | 'decided' | 'all'>('open');
  const [verdict, setVerdict] = useState('');
  const [items, setItems] = useState<AdminFeedback[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const statuses = which === 'open' ? ['PENDING_REVIEW', 'UNDER_REVIEW'] : which === 'decided' ? ['APPROVED', 'REJECTED', 'UNCERTAIN', 'TRAINING_APPROVED', 'EVALUATION_LOCKED'] : FEEDBACK_STATUSES.filter(item => item !== 'not_submitted');
    let live = true;
    setItems(null);
    api.feedbackQueue(statuses, verdict).then(data => { if (live) setItems(data.items); }).catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
  }, [which, verdict]);
  return (
    <>
      <div className="filters">
        <div className="chips" role="group" aria-label="Which feedback">
          {(['open', 'decided', 'all'] as const).map(key => <button key={key} type="button" aria-pressed={which === key} onClick={() => setWhich(key)}>{key === 'open' ? 'Awaiting review' : key}</button>)}
        </div>
        <div className="chips" role="group" aria-label="Verdict">
          {[['', 'Any verdict'], ['incorrect', 'Says incorrect'], ['correct', 'Says correct']].map(([key, name]) => <button key={key} type="button" aria-pressed={verdict === key} onClick={() => setVerdict(key)}>{name}</button>)}
        </div>
      </div>
      {error && <Problem>{error}</Problem>}
      {!items && !error && <Loading>Opening feedback</Loading>}
      {items && (items.length ? (
        <div className="table-scroll"><table className="table">
          <thead><tr><th>Submission</th><th>User</th><th>AI result</th><th>User says</th><th>Status</th><th>Flags</th><th>Given</th><th aria-label="Open" /></tr></thead>
          <tbody>{items.map(item => (
            <tr key={item.id}>
              <td><span className="preview">{item.preview || '–'}</span></td>
              <td className="mono">{item.user}</td>
              <td>{CLASS_WORDS[item.original_classification]} <small>{item.original_risk_level}</small></td>
              <td>{item.verdict}{item.suggested_classification && <small>Suggests {CLASS_WORDS[item.suggested_classification]}</small>}</td>
              <td>{FEEDBACK_WORDS[item.status]}</td>
              <td>{item.flags.length ? <span className="flag-text">{item.flags.join(', ')}</span> : 'none'}</td>
              <td>{utc(item.created_at)}</td>
              <td><a href={`#/admin/case/${encodeURIComponent(item.case_id)}`}>Review</a></td>
            </tr>
          ))}</tbody>
        </table></div>
      ) : <Unknown title="Nothing here">No feedback matches.</Unknown>)}
    </>
  );
}

function Audit() {
  const [data, setData] = useState<{ entries: AuditEntry[]; chain: { intact: boolean; broken_at: number | null; entries: number } } | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { api.auditLog().then(setData).catch(problem => setError(problem.message)); }, []);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading>Reading the audit log</Loading>;
  return (
    <>
      <p className={data.chain.intact ? 'fineprint' : 'attention'}>{data.chain.intact ? `The chain of ${data.chain.entries} entries is intact: none was edited or removed.` : `The chain is broken at entry ${data.chain.broken_at}: an entry was edited or removed.`} Entries can't be changed or deleted.</p>
      <div className="table-scroll"><table className="table">
        <thead><tr><th>#</th><th>When</th><th>Who</th><th>Action</th><th>On</th><th>Details</th></tr></thead>
        <tbody>{data.entries.map(entry => (
          <tr key={entry.seq}>
            <td>{entry.seq}</td><td>{utc(entry.at)}</td><td className="mono">{entry.actor} ({entry.actor_role})</td>
            <td>{entry.action.replaceAll('_', ' ')}</td><td className="mono">{entry.target_type} {entry.target_id.slice(0, 8)}</td>
            <td className="mono audit-details">{JSON.stringify(entry.details)}</td>
          </tr>
        ))}</tbody>
      </table></div>
    </>
  );
}

const VERIFIABLE: Classification[] = ['likely_safe', 'suspicious', 'potentially_fraudulent'];
const LEVEL_WORDS: Record<RiskLevel, string> = { low: 'Low', moderate: 'Moderate', high: 'High', critical: 'Critical' } as Record<RiskLevel, string>;
const DEFAULT_LEVEL: Record<string, RiskLevel> = { likely_safe: 'low', suspicious: 'moderate', potentially_fraudulent: 'high' };

/** Says which risk level the chosen result will get, the same way the server picks it. */
function levelNote(verified: string, original: string, originalLevel: RiskLevel): string {
  if (!verified) return 'The risk level follows from the result you choose.';
  if (verified === original) return `Risk level: ${LEVEL_WORDS[originalLevel] ?? originalLevel}, kept from the original check because the result is unchanged.`;
  return `Risk level: ${LEVEL_WORDS[DEFAULT_LEVEL[verified]]}, set automatically from the result you chose.`;
}

function FeedbackActions({ item, mine, onDone }: { item: AdminFeedback; mine: boolean; onDone: () => void }) {
  const [verified, setVerified] = useState<string>(item.suggested_classification || (item.verdict === 'correct' ? item.original_classification : ''));
  const [level, setLevel] = useState('');
  const [explanation, setExplanation] = useState('');
  const trainingReason = (item.decision_explanation || '').trim().length >= 5 ? item.decision_explanation!.trim() : 'Same as the approval decision.';
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const run = async (work: () => Promise<unknown>) => {
    setBusy(true); setError('');
    try { await work(); onDone(); } catch (problem) { setError((problem as Error).message); } finally { setBusy(false); }
  };
  const open = item.status === 'PENDING_REVIEW' || item.status === 'UNDER_REVIEW' || item.status === 'UNCERTAIN';
  const decide = (action: string) => run(() => api.decideFeedback(item.id, {
    action, explanation, verified_classification: action === 'approve' && verified ? verified : null, verified_risk_level: action === 'approve' && level ? level : null,
  }));
  return (
    <div className="decision">
      {mine && <p className="attention">This is your own submission. You can decide it; the audit log marks it as a self-review.</p>}
      {open && (
        <>
          {item.status === 'PENDING_REVIEW' && <button type="button" className="button button-small" disabled={busy} onClick={() => run(() => api.startFeedbackReview(item.id))}>Start review</button>}
          <label className="select-field">Correct result (needed to approve)
            <select value={verified} onChange={event => setVerified(event.target.value)}>
              <option value="">Choose</option>
              {VERIFIABLE.map(choice => <option key={choice} value={choice}>{CLASS_WORDS[choice]}</option>)}
            </select>
          </label>
          <p className="fineprint">{levelNote(verified, item.original_classification, item.original_risk_level)}</p>
          <details className="advanced">
            <summary>Set the risk level yourself (rarely needed)</summary>
            <label className="select-field">Risk level
              <select value={level} onChange={event => setLevel(event.target.value)}>
                <option value="">Automatic, as above</option>
                {(['low', 'moderate', 'high', 'critical'] as RiskLevel[]).map(value => <option key={value} value={value}>{LEVEL_WORDS[value]}</option>)}
              </select>
            </label>
          </details>
          <label className="field">Explanation of your decision (required; a request for information is shown to the user)
            <textarea value={explanation} onChange={event => setExplanation(event.target.value)} rows={3} maxLength={2000} />
          </label>
          <div className="decision-buttons">
            <button type="button" className="button button-primary" disabled={busy || explanation.trim().length < 5 || !verified} onClick={() => decide('approve')}>Approve</button>
            <button type="button" className="button" disabled={busy || explanation.trim().length < 5} onClick={() => decide('reject')}>Reject</button>
            <button type="button" className="button" disabled={busy || explanation.trim().length < 5} onClick={() => decide('uncertain')}>Mark uncertain</button>
            <button type="button" className="button" disabled={busy || explanation.trim().length < 5} onClick={() => decide('request_info')}>Request information</button>
          </div>
        </>
      )}
      {item.status === 'APPROVED' && (
        <>
          <p>Approved. New checks already use this correction. Choose whether it may also be used to train the next model; your explanation above is recorded as the reason.</p>
          <div className="decision-buttons">
            <button type="button" className="button button-primary" disabled={busy} onClick={() => run(() => api.decideTraining(item.id, 'training_approved', trainingReason))}>Approve for training</button>
            <button type="button" className="button" disabled={busy} onClick={() => run(() => api.decideTraining(item.id, 'evaluation_locked', trainingReason))}>Lock for evaluation only</button>
          </div>
        </>
      )}
      {error && <Problem>{error}</Problem>}
      <p className="fineprint">Every action is written to the audit log. Nothing here changes the AI result, the model or the rules.</p>
    </div>
  );
}

function AdminCase({ caseId }: { caseId: string }) {
  const [data, setData] = useState<ReviewCase | null>(null);
  const [error, setError] = useState('');
  const load = useCallback(() => { setError(''); api.getReviewCase(caseId).then(setData).catch(problem => setError(problem.message)); }, [caseId]);
  useEffect(load, [load]);
  if (error) return <Problem>{error}</Problem>;
  if (!data) return <Loading>Opening the submission</Loading>;
  const report = data.case;
  const review = report.review;
  return (
    <div className="admin-case">
      <p><a href="#/admin/results">Back to all results</a> · submitted by <span className="mono">{data.user}</span> · <span className="mono">{report.case_id}</span></p>
      <div className="compare">
        <section><h2>Original AI result</h2>
          <p><span className={`class-tag tone-${CLASS_TONE[report.classification || 'suspicious']}`}>{CLASS_WORDS[report.classification || 'suspicious']}</span> <span className={`risk risk-${report.overall_risk}`}>{report.overall_risk}</span></p>
          <p>Score {report.final_assessment?.risk_score == null ? '–' : Math.round(report.final_assessment.risk_score * 100)} · model {report.final_assessment?.model_version || '–'} · {utc(report.created_at)}</p>
        </section>
        <section><h2>User suggestion</h2>
          {data.user_feedback.length ? data.user_feedback.map(item => (
            <p key={item.id}>{item.verdict === 'correct' ? 'Says the result is correct.' : `Says incorrect${item.suggested_classification ? `; suggests ${CLASS_WORDS[item.suggested_classification]}` : ''}.`}<small>{FEEDBACK_WORDS[item.status]} · {utc(item.created_at)}</small></p>
          )) : <p>No feedback.</p>}
        </section>
        <section><h2>Administrator-verified decision</h2>
          {review?.published ? <p><strong>{review.final_classification ? CLASS_WORDS[review.final_classification] : review.final_risk}</strong><small>{review.status} · {utc(review.reviewed_at)}</small></p> : <p>None yet.</p>}
        </section>
      </div>
      <Section title="What was submitted" kind="observed">
        {data.submission.text ? <pre className="submitted">{data.submission.text}</pre> : <p className="fineprint">{data.submission.raw_purged_at ? 'The text was removed after the retention period. Masked copy: ' + (data.submission.redacted_text || 'none') : 'No text.'}</p>}
        {data.submission.url && <p>Link: <span className="mono">{data.submission.url}</span> (not opened from here)</p>}
        {data.duplicates.length > 0 && <p>Same message in {data.duplicates.length} other submission(s): {data.duplicates.map(other => <a key={other} className="mono" href={`#/admin/case/${encodeURIComponent(other)}`}>{other.slice(0, 8)} </a>)}</p>}
      </Section>
      <AssessmentPanel report={report} />
      {data.user_feedback.map(item => (
        <Section key={item.id} title={`Feedback from ${item.user}: ${FEEDBACK_WORDS[item.status]}`} kind="observed">
          <p>{item.verdict === 'correct' ? 'The user says the AI result is correct.' : 'The user says the AI result is incorrect.'}{item.suggested_classification && ` Suggested: ${CLASS_WORDS[item.suggested_classification]}.`}</p>
          {item.explanation && <p>Explanation: {item.explanation}</p>}
          {item.evidence && <p>Evidence: {item.evidence}</p>}
          {item.flags.length > 0 && <p className="attention">Flags: {item.flags.join(', ')}</p>}
          {item.messages.map(message => <p key={message.created_at + message.body} className="fineprint">{message.author_role}: {message.body}</p>)}
          {item.decision_explanation && <p className="fineprint">Decision by {item.decided_by} on {utc(item.decided_at)}: {item.decision_explanation}</p>}
          <FeedbackActions item={item} mine={data.submitted_by_you} onDone={load} />
        </Section>
      ))}
      {data.history.length > 0 && (
        <Section title="Previous administrator decisions" kind="observed">
          <ol>{data.history.map(item => <li key={item.id}>{utc(item.created_at)}: {item.action.replaceAll('_', ' ')} → {item.final_risk || 'no level'}{item.correction ? ` (${item.correction.replaceAll('_', ' ')})` : ''}{item.reason ? `. ${item.reason}` : ''}</li>)}</ol>
        </Section>
      )}
      {data.audit.length > 0 && (
        <Section title="Audit trail for this submission" kind="observed">
          <ol>{data.audit.map(entry => <li key={entry.seq}>{utc(entry.at)}: {entry.action.replaceAll('_', ' ')} by {entry.actor} ({entry.actor_role})</li>)}</ol>
        </Section>
      )}
    </div>
  );
}

export default function Admin({ section, caseId, isAdmin }: { section: string; caseId: string; isAdmin: boolean }) {
  if (!isAdmin) return <div className="page"><Unknown title="Administrators only">Sign in with an administrator account.</Unknown></div>;
  return (
    <div className="page">
      <header className="page-head">
        <h1>Administration</h1>
        <p>Every submission and its AI result, user feedback awaiting verification, training eligibility, and independently measured performance. Users see their results at once; verification here concerns feedback and future training data only.</p>
      </header>
      {!caseId && (
        <nav className="chips" aria-label="Administration sections">
          {SECTIONS.map(([key, name]) => <a key={key} className="chip-link" href={`#/admin${key ? `/${key}` : ''}`} aria-current={section === key ? 'page' : undefined}>{name}</a>)}
        </nav>
      )}
      {caseId ? <AdminCase caseId={caseId} />
        : section === 'results' ? <Results />
        : section === 'feedback' ? <FeedbackQueue />
        : section === 'evaluation' ? <Evaluation />
        : section === 'audit' ? <Audit />
        : <Overview />}
    </div>
  );
}

