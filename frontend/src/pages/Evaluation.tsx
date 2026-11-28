import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { utc } from '../lib/format';
import type { BinaryScores, EvaluationPage, EvaluationRun, ThreeWayScores } from '../types';
import { Card, CLASS_WORDS } from '../ui/charts';
import { Loading, Problem, Section } from '../ui/ui';

const percent = (value: number | null | undefined) => (value == null ? '–' : `${(value * 100).toFixed(1)}%`);
const score = (value: number | null | undefined) => (value == null ? '–' : value.toFixed(3));
const NAMES: Record<string, string> = { ...CLASS_WORDS, inconclusive: 'Inconclusive' };
const COLUMNS = ['likely_safe', 'suspicious', 'potentially_fraudulent', 'inconclusive'];
const ROWS = ['likely_safe', 'suspicious', 'potentially_fraudulent'];

/** Precision, recall, F1 and the scam-versus-genuine confusion matrix. */
function Binary({ data }: { data: BinaryScores }) {
  const { tp, fn, fp, tn } = data.matrix;
  return (
    <>
      <div className="stat-cards">
        <Card value={percent(data.precision)} label="Precision" />
        <Card value={percent(data.recall)} label="Recall" />
        <Card value={score(data.f1)} label="F1-score" />
        <Card value={percent(data.accuracy)} label="Accuracy" />
        <Card value={percent(data.false_positive_rate)} label="False positive rate" tone="moderate" />
        <Card value={percent(data.false_negative_rate)} label="False negative rate" tone="high" />
        <Card value={percent(data.inconclusive_rate)} label="Inconclusive" />
      </div>
      <div className="table-scroll"><table className="table confusion" aria-label="Confusion matrix, scam against genuine">
        <thead><tr><th>Actual \ App said</th><th>Flagged (scam)</th><th>Likely safe</th></tr></thead>
        <tbody>
          <tr><th>Scam</th><td className="hit">{tp}<small>true positives</small></td><td className="miss">{fn}<small>false negatives (missed scams)</small></td></tr>
          <tr><th>Genuine</th><td className="miss">{fp}<small>false positives (false alarms)</small></td><td className="hit">{tn}<small>true negatives</small></td></tr>
        </tbody>
      </table></div>
    </>
  );
}

/** The expected class against the app's class, with per-class scores. */
function ThreeWay({ data }: { data: ThreeWayScores }) {
  return (
    <>
      <div className="table-scroll"><table className="table confusion" aria-label="Confusion matrix, three classes">
        <thead><tr><th>Actual \ App said</th>{COLUMNS.map(name => <th key={name}>{NAMES[name]}</th>)}</tr></thead>
        <tbody>{ROWS.map(row => (
          <tr key={row}><th>{NAMES[row]}</th>{COLUMNS.map(column => (
            <td key={column} className={row === column ? 'hit' : data.matrix[row][column] ? 'miss' : undefined}>{data.matrix[row][column]}</td>
          ))}</tr>
        ))}</tbody>
      </table></div>
      <div className="table-scroll"><table className="table">
        <thead><tr><th>Class</th><th>Cases</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
        <tbody>
          {ROWS.map(name => {
            const item = data.per_class[name];
            return <tr key={name}><td>{NAMES[name]}</td><td>{item.support}</td><td>{percent(item.precision)}</td><td>{percent(item.recall)}</td><td>{score(item.f1)}</td></tr>;
          })}
          <tr><td><b>Macro average</b></td><td>–</td><td>{percent(data.macro.precision)}</td><td>{percent(data.macro.recall)}</td><td>{score(data.macro.f1)}</td></tr>
        </tbody>
      </table></div>
      <p className="fineprint">Exact three-way accuracy: {percent(data.accuracy)}.</p>
    </>
  );
}

function Breakdown({ run }: { run: EvaluationRun }) {
  return (
    <div className="table-scroll"><table className="table">
      <thead><tr><th>Group</th><th>Cases</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positives</th><th>False negatives</th><th>Exact class</th></tr></thead>
      <tbody>{(['channel', 'language'] as const).flatMap(kind => Object.entries(run.breakdown[kind]).map(([name, item]) => (
        <tr key={`${kind}-${name}`}><td>{kind === 'channel' ? name.toUpperCase() : name}<small>{kind}</small></td><td>{item.n}</td>
          <td>{percent(item.precision)}</td><td>{percent(item.recall)}</td><td>{score(item.f1)}</td>
          <td>{percent(item.false_positive_rate)}</td><td>{percent(item.false_negative_rate)}</td><td>{percent(item.exact)}</td></tr>
      )))}</tbody>
    </table></div>
  );
}

export default function Evaluation() {
  const [data, setData] = useState<EvaluationPage | null>(null);
  const [error, setError] = useState('');
  const [useAi, setUseAi] = useState<boolean | null>(null);
  const running = data?.job.status === 'running';

  const load = () => api.evaluation().then(found => {
    setData(found);
    setUseAi(current => current ?? found.contextual_ai_configured);
    if (found.job.status === 'failed' && found.job.error) setError(`The last run failed: ${found.job.error}`);
  }).catch(problem => setError(problem.message));
  useEffect(() => { load(); }, []);
  // A run goes on in the background on the server; the page checks on it every few seconds.
  useEffect(() => {
    if (!running) return undefined;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [running]);

  async function run() {
    setError('');
    try {
      const job = await api.runEvaluation(Boolean(useAi));
      setData(current => (current ? { ...current, job } : current));
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : String(problem));
    }
  }

  if (!data && !error) return <Loading>Loading the evaluation…</Loading>;
  const latest = data?.latest;
  return (
    <>
      <Section title="Evaluate the app on labelled cases" lead={`Runs ${data?.cases ?? 'the'} labelled SMS, email and URL cases (English, Hindi, Hinglish, Bangla) through the same checks a user's message goes through. Nothing is saved to anyone's history.`}>
        <div className="evaluation-run">
          <label title="The contextual AI already reads every user's check. This box only decides whether this test run measures the app with it or without it.">
            <input type="checkbox" checked={Boolean(useAi)} onChange={event => setUseAi(event.target.checked)} disabled={running || !data?.contextual_ai_configured} />
            {' '}Measure with the contextual AI too{data?.contextual_ai_configured ? ' (one API call per case, about 2 minutes)' : ' (not configured on this server)'}
          </label>
          <button type="button" className="button button-primary" onClick={run} disabled={running}>{running ? 'Running…' : 'Run evaluation'}</button>
        </div>
        <p className="fineprint">This only affects this test run. On user checks the contextual AI is {data?.contextual_ai_configured ? 'on for every message' : 'off on this server'}, whatever this box says. Measuring without it shows what the AI adds.</p>
        {running && <Loading>Checking case {data?.job.done ?? 0} of {data?.job.total ?? data?.cases}{data?.job.use_ai ? ', with the contextual AI' : ''}…</Loading>}
        {error && <Problem>{error}</Problem>}
      </Section>
      {latest ? (
        <>
          <Section title="Scam versus genuine" kind="estimate" lead={`Run ${utc(latest.run_at)} · ${latest.n} cases · ${latest.seconds}s · model ${latest.model || '–'} · contextual AI ${latest.contextual_ai || 'off'}. A scam counts as caught when the app says anything but Likely safe.`}>
            <Binary data={latest.binary} />
          </Section>
          <Section title="Three-way classification" lead="Likely safe, Suspicious and Potentially fraudulent, as the brief names them, with Inconclusive kept apart.">
            <ThreeWay data={latest.three_way} />
          </Section>
          <Section title="By channel and language">
            <Breakdown run={latest} />
          </Section>
          <Section title={`Wrong results (${latest.errors.length})`} lead="False positives and false negatives, with what the app said and why.">
            {latest.errors.length ? (
              <ul className="evaluation-errors">{latest.errors.map(item => (
                <li key={item.id}>
                  <b>{item.id}</b> ({item.channel}, {item.language}): expected <b>{NAMES[item.expected]}</b>, the app said <b>{NAMES[item.predicted] || item.predicted}</b>
                  {item.score != null && ` (score ${Math.round(item.score * 100)})`}. <small>Case: {item.why}</small>
                  <details><summary>Why the app said this</summary><p>{item.explanation}</p><ol>{item.steps.map(step => <li key={step}>{step}</li>)}</ol></details>
                </li>
              ))}</ul>
            ) : <p>Every case was on the right side.</p>}
            {latest.near_misses.length > 0 && <p className="fineprint">Right side but another class: {latest.near_misses.join(', ')}.</p>}
            <ul className="fineprint">{latest.caveats.map(item => <li key={item}>{item}</li>)}</ul>
          </Section>
        </>
      ) : <Section title="No evaluation yet"><p>Press Run evaluation to measure the app as it runs now.</p></Section>}
      {data && data.history.length > 1 && (
        <Section title="Earlier runs">
          <div className="table-scroll"><table className="table">
            <thead><tr><th>Run</th><th>Cases</th><th>AI</th><th>Precision</th><th>Recall</th><th>F1</th><th>Accuracy</th><th>False positives</th></tr></thead>
            <tbody>{[...data.history].reverse().map(item => (
              <tr key={item.run_at}><td>{utc(item.run_at)}<small>{item.model}</small></td><td>{item.n}</td><td>{item.contextual_ai || 'off'}</td>
                <td>{percent(item.precision)}</td><td>{percent(item.recall)}</td><td>{score(item.f1)}</td><td>{percent(item.accuracy)}</td><td>{percent(item.false_positive_rate)}</td></tr>
            ))}</tbody>
          </table></div>
        </Section>
      )}
      {data && (
        <Section title="AI result against administrator-verified decisions" lead={data.verified.note}>
          {data.verified.n && data.verified.binary && data.verified.three_way ? (
            <><p className="fineprint">{data.verified.n} verified case(s).</p><Binary data={data.verified.binary} /><ThreeWay data={data.verified.three_way} /></>
          ) : <p>No administrator has verified feedback yet.</p>}
        </Section>
      )}
    </>
  );
}
