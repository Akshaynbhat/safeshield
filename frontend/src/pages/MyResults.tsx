import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { RISK_LEVELS, utc } from '../lib/format';
import { caseHref } from '../lib/route';
import type { Analytics, EvaluationSummary, ResultsPage } from '../types';
import { AccuracyCard } from './Overview';
import { BarList, Card, CLASS_TONE, CLASS_WORDS, DayColumns, Pager, SortHeader, THREE_CLASSES, TYPE_WORDS, USER_FEEDBACK_WORDS, words } from '../ui/charts';
import { Loading, Problem, Unknown } from '../ui/ui';

const FEEDBACK_FILTERS = ['not_submitted', 'PENDING_REVIEW', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'UNCERTAIN'];
const EMPTY = { classification: '', risk_level: '', submission_type: '', feedback_status: '', date_from: '', date_to: '' };

export function useDebounced(value: string, wait = 300): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value), wait);
    return () => window.clearTimeout(timer);
  }, [value, wait]);
  return settled;
}

function Summary({ data }: { data: Analytics }) {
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
        <Card value={data.feedback_submitted} label="Feedback submitted" />
        <Card value={data.feedback_awaiting_review} label="Awaiting admin review" />
      </div>
      <div className="chart-grid">
        <DayColumns title="Submissions per day" data={data.submissions_per_day} />
        <BarList title="Classification" data={data.classification} labels={CLASS_WORDS} tones={CLASS_TONE} />
        <BarList title="Risk level" data={data.risk_level} tones={{ low: 'low', moderate: 'moderate', high: 'high', critical: 'critical' }} />
        <BarList title="Submission type" data={data.submission_type} labels={TYPE_WORDS} />
        <BarList title="Feedback status" data={data.feedback_status} labels={USER_FEEDBACK_WORDS} />
      </div>
    </>
  );
}

export default function MyResults({ signedIn }: { signedIn: boolean }) {
  const [analytics, setAnalytics] = useState<Analytics | null>(null);
  const [rows, setRows] = useState<ResultsPage | null>(null);
  const [error, setError] = useState('');
  const [filters, setFilters] = useState(EMPTY);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('created_at');
  const [order, setOrder] = useState('desc');
  const q = useDebounced(search.trim());
  const [accuracy, setAccuracy] = useState<EvaluationSummary | null>(null);

  useEffect(() => {
    let live = true;
    api.evaluationSummary().then(found => { if (live) setAccuracy(found.summary); }).catch(() => undefined);
    return () => { live = false; };
  }, []);

  useEffect(() => {
    if (!signedIn) return undefined;
    let live = true;
    api.myAnalytics().then(data => { if (live) setAnalytics(data); }).catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
  }, [signedIn]);

  useEffect(() => {
    if (!signedIn) return undefined;
    let live = true;
    setRows(null);
    api.myResults({ ...filters, q, page, page_size: 20, sort, order })
      .then(data => { if (live) setRows(data); })
      .catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
  }, [signedIn, filters, q, page, sort, order]);

  if (!signedIn) {
    return <div className="page"><Unknown title="Sign in to see your results">Your results and feedback are kept with your account. <a href="#/account">Sign in</a></Unknown></div>;
  }
  const set = (key: keyof typeof EMPTY, value: string) => { setFilters(now => ({ ...now, [key]: value })); setPage(1); };
  const onSort = (field: string) => { setOrder(sort === field && order === 'desc' ? 'asc' : 'desc'); setSort(field); setPage(1); };
  const filtered = Object.values(filters).some(Boolean) || q;

  return (
    <div className="page">
      <header className="page-head">
        <h1>My results</h1>
        <p>Every message and link you checked, with the AI result you got at the time. Results are automated signals, not verdicts. Feedback you give goes to an administrator for verification; it never changes the original result.</p>
      </header>
      {error && <Problem>{error}</Problem>}
      {analytics ? <Summary data={analytics} /> : !error && <Loading>Counting your results</Loading>}
      {accuracy && <AccuracyCard data={accuracy} />}

      <section className="results-filters" aria-label="Filter results">
        <label className="select-field">Classification
          <select value={filters.classification} onChange={event => set('classification', event.target.value)}>
            <option value="">Any</option>
            {THREE_CLASSES.map(key => [key, CLASS_WORDS[key]]).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
          </select>
        </label>
        <label className="select-field">Risk level
          <select value={filters.risk_level} onChange={event => set('risk_level', event.target.value)}>
            <option value="">Any</option>
            {RISK_LEVELS.map(level => <option key={level} value={level}>{level}</option>)}
          </select>
        </label>
        <label className="select-field">Type
          <select value={filters.submission_type} onChange={event => set('submission_type', event.target.value)}>
            <option value="">Any</option>
            {['text', 'url', 'text_and_url'].map(kind => <option key={kind} value={kind}>{TYPE_WORDS[kind]}</option>)}
          </select>
        </label>
        <label className="select-field">Feedback
          <select value={filters.feedback_status} onChange={event => set('feedback_status', event.target.value)}>
            <option value="">Any</option>
            {FEEDBACK_FILTERS.map(status => <option key={status} value={status}>{USER_FEEDBACK_WORDS[status]}</option>)}
          </select>
        </label>
        <label className="field">From<input type="date" value={filters.date_from} onChange={event => set('date_from', event.target.value)} /></label>
        <label className="field">To<input type="date" value={filters.date_to} onChange={event => set('date_to', event.target.value)} /></label>
        <label className="field results-search">Search<input type="search" value={search} onChange={event => { setSearch(event.target.value); setPage(1); }} placeholder="Words in a message or summary" /></label>
        {filtered && <button type="button" className="text-button" onClick={() => { setFilters(EMPTY); setSearch(''); setPage(1); }}>Clear filters</button>}
        {rows && rows.total > 0 && (
          <a className="button results-export" href={api.myResultsCsvUrl({ ...filters, q, sort, order })} download
            title="Every result these filters match, not only this page. Message previews are masked.">
            Download CSV ({rows.total.toLocaleString()})
          </a>
        )}
      </section>

      {!rows && !error && <Loading>Opening your results</Loading>}
      {rows && (rows.items.length ? (
        <div className="table-scroll">
          <table className="table table-results">
            <thead>
              <tr>
                <th>Submission</th>
                <th>Type</th>
                <SortHeader label="AI classification" field="classification" sort={sort} order={order} onSort={onSort} />
                <SortHeader label="Score" field="risk_score" sort={sort} order={order} onSort={onSort} />
                <SortHeader label="Level" field="risk_level" sort={sort} order={order} onSort={onSort} />
                <SortHeader label="Submitted" field="created_at" sort={sort} order={order} onSort={onSort} />
                <th>Feedback</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.items.map(item => (
                <tr key={item.case_id}>
                  <td><span className="preview">{item.preview || '–'}</span><small className="mono">{item.case_id.slice(0, 8)}</small></td>
                  <td>{words(TYPE_WORDS, item.submission_type)}</td>
                  <td><span className={`class-tag tone-${CLASS_TONE[item.classification]}`}>{CLASS_WORDS[item.classification]}</span>
                    {item.verified_classification && <small>Admin-verified: {CLASS_WORDS[item.verified_classification]}</small>}</td>
                  <td>{item.risk_score == null ? '–' : Math.round(item.risk_score * 100)}</td>
                  <td><span className={`risk risk-${item.risk_level}`}>{item.risk_level}</span></td>
                  <td>{utc(item.created_at)}</td>
                  <td>{words(USER_FEEDBACK_WORDS, item.feedback_status)}</td>
                  <td><a href={caseHref(item.case_id)}>Open</a></td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pager page={rows.page} pages={rows.pages} total={rows.total} onPage={setPage} />
        </div>
      ) : <Unknown title={filtered ? 'No results match' : 'No results yet'}>{filtered ? 'Change or clear the filters.' : <>Check a message on the <a href="#/">Check</a> page.</>}</Unknown>)}
    </div>
  );
}
