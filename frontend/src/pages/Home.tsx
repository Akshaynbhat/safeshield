import { IndianRupee, Link2, Mail, MessageSquareText, ShieldCheck } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api } from '../api.js';
import { utc } from '../lib/format';
import { caseHref, go } from '../lib/route';
import { rememberResult } from '../lib/session';
import type { CaseSummary, Scenario } from '../types';
import { Problem } from '../ui/ui';

function Working({ search, onCancel }: { search: boolean; onCancel: () => void }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setSeconds(value => value + 1), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <div className="working" role="status">
      <div>
        <h2>Checking it now</h2>
        <ul className="lines">
          <li>Scoring the message with the scam model and rules, and checking any link in it</li>
          {search && <li>Opening the link, asking a domain registry about it and comparing claims with public sources</li>}
        </ul>
        <p className="working-time">{Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, '0')} so far. {search ? 'With search on, this can take up to 3 minutes.' : 'This usually takes under a minute.'}</p>
        <button type="button" className="button" onClick={onCancel}>Stop waiting</button>
      </div>
    </div>
  );
}

function Intake() {
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [search, setSearch] = useState(false);
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState('');
  const abort = useRef<AbortController | null>(null);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const cleanText = text.trim();
    const cleanUrl = url.trim();
    if (!cleanText && !cleanUrl) {
      setMessage('Add the message text or a link to check.');
      return;
    }
    setMessage('');
    setWorking(true);
    abort.current = new AbortController();
    try {
      const result = await api.analyze({ text: cleanText, url: cleanUrl, searchWeb: search, signal: abort.current.signal });
      rememberResult(result);
      go(caseHref(result.case_id));
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setWorking(false);
    }
  };

  if (working) return <Working search={search} onCancel={() => abort.current?.abort()} />;

  return (
    <form className="intake" noValidate onSubmit={submit}>
      <label className="field">Message or email text
        <textarea className="textarea resize-none" value={text} onChange={event => setText(event.target.value)} maxLength={20000} rows={4} placeholder="Paste a suspicious SMS, WhatsApp message or email. Links inside it are checked too." />
      </label>
      <label className="field">Link
        <input type="url" value={url} onChange={event => setUrl(event.target.value)} placeholder="https://example.org/login" />
      </label>
      <label className="consent">
        <input type="checkbox" checked={search} onChange={event => setSearch(event.target.checked)} />
        <span>
          <strong>Also check the live link and public sources</strong>
          <small>Off unless you tick it. Opens the submitted link, follows known short links, asks a public domain registry about it, and sends search words from your text to public fact sources.</small>
        </span>
      </label>
      {message && <Problem>{message}</Problem>}
      <button type="submit" className="button button-primary button-large">Check it</button>
    </form>
  );
}

function Demos({ scenarios, onReplay, replayError }: { scenarios: Scenario[]; onReplay: (id: string) => void; replayError: string }) {
  if (!scenarios.length) return null;
  return (
    <div className="demos">
      <p>Or open a demo. It uses invented data and works with no internet:</p>
      <div className="demo-links">
        {scenarios.map(scenario => (
          <button key={scenario.id} type="button" className="button" title={scenario.label} onClick={() => onReplay(scenario.id)}>{scenario.title}</button>
        ))}
      </div>
      {replayError && <Problem>{replayError}</Problem>}
    </div>
  );
}

function Recent({ cases }: { cases: CaseSummary[] }) {
  return (
    <section className="recent">
      <h2>Recent cases</h2>
      {cases.length ? (
        <ol>
          {cases.map(item => (
            <li key={item.case_id}>
              <a href={caseHref(item.case_id)}>
                <span className={`risk risk-${item.overall_risk}`}>{item.overall_risk}</span>
                <span className="recent-summary">{item.summary}</span>
                <span className="recent-time">{utc(item.created_at)}{item.is_replay ? ', replay' : ''}</span>
              </a>
            </li>
          ))}
        </ol>
      ) : <p>Nothing saved yet. Check something above, or open a demo.</p>}
      <a className="text-link" href="#/cases">See all saved cases</a>
    </section>
  );
}

export default function Home() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [replayError, setReplayError] = useState('');
  useEffect(() => {
    let live = true;
    api.getReplayScenarios().then(data => { if (live) setScenarios(data.scenarios); }).catch(() => undefined);
    api.getHistory('', 5).then(data => { if (live) setCases(data.cases); }).catch(() => undefined);
    return () => { live = false; };
  }, []);

  const startReplay = async (id: string) => {
    setReplayError('');
    try {
      const result = await api.startReplay(id);
      rememberResult(result);
      go(caseHref(result.case_id));
    } catch (error) { setReplayError((error as Error).message); }
  };

  return (
    <>
      <div className="hero">
        <div className="hero-copy">
          <p className="hero-kicker"><ShieldCheck size={18} aria-hidden="true" />SafeShield · scam and fraud checks for India</p>
          <h1><span>Check it</span> <span className="hero-red">before you</span> <span className="hero-block">trust it</span></h1>
          <p className="hero-strip">Paste a message, email or link</p>
          <p className="hero-lead">You get a risk level and score, the exact warning signs and where they were found, and what to do next. Results are signals for a person to review, not proof.</p>
        </div>
        <ul className="hero-tiles" aria-label="What it checks">
          <li className="tile tile-black"><MessageSquareText size={44} aria-hidden="true" /><span>SMS &amp; WhatsApp</span></li>
          <li className="tile tile-red"><Mail size={44} aria-hidden="true" /><span>Emails</span></li>
          <li className="tile tile-yellow"><Link2 size={44} aria-hidden="true" /><span>Links</span></li>
          <li className="tile tile-black tile-beam"><IndianRupee size={44} aria-hidden="true" /><span>Payment requests</span></li>
        </ul>
        <div className="hero-form">
          <Intake />
          <Demos scenarios={scenarios} onReplay={startReplay} replayError={replayError} />
        </div>
      </div>
      <div className="home-below">
        <Recent cases={cases} />
      </div>
    </>
  );
}
