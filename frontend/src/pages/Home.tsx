import { IndianRupee, Link2, Mail, MessageSquareText, ShieldCheck } from 'lucide-react';
import { useEffect, useRef, useState, type CSSProperties, type FormEvent } from 'react';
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

const TEXT_LIMIT = 20000;
const EMAIL_HEADER = /^(from|to|subject|date|reply-to|return-path|received|message-id|mime-version|content-type)\s*:/gim;

/** An email pasted with its headers: two or more header lines near the top, one of them From or Subject. */
export function looksLikeEmail(text: string): boolean {
  const head = text.trimStart().split(/\r?\n/).slice(0, 25).join('\n');
  return (head.match(EMAIL_HEADER) || []).length >= 2 && /^(from|subject)\s*:/im.test(head);
}

type IntakeKind = 'sms' | 'email' | 'link' | 'payment';

const KINDS: { kind: IntakeKind; name: string; tone: string; Icon: typeof Mail }[] = [
  { kind: 'sms', name: 'SMS & WhatsApp', tone: 'tile-black', Icon: MessageSquareText },
  { kind: 'email', name: 'Emails', tone: 'tile-red', Icon: Mail },
  { kind: 'link', name: 'Links', tone: 'tile-yellow', Icon: Link2 },
  { kind: 'payment', name: 'Payment requests', tone: 'tile-black tile-beam', Icon: IndianRupee },
];

const TEXT_FIELD: Record<Exclude<IntakeKind, 'link'>, [string, string]> = {
  sms: ['SMS or WhatsApp message', 'Paste the whole message, for example one saying your account will be blocked unless you share an OTP.'],
  email: ['Email text', 'Paste the email with its headers (From, To, Subject) if you can, so the email model reads it too. Links inside it are checked as well.'],
  payment: ['Payment request', 'Paste the UPI collect request, QR text or message asking you to pay, or to "receive" money.'],
};

/** The four tiles: each one picks what you're checking and takes you to the box to paste it in. */
function KindTiles({ kind, onPick }: { kind: IntakeKind | null; onPick: (kind: IntakeKind) => void }) {
  return (
    <div className="hero-tiles" role="group" aria-label="What do you want to check?">
      {KINDS.map(({ kind: value, name, tone, Icon }) => (
        <button key={value} type="button" className={`tile ${tone}`} aria-pressed={kind === value}
          aria-controls={value === 'link' ? 'intake-link' : 'intake-text'} onClick={() => onPick(value)}>
          <Icon size={44} aria-hidden="true" />
          <span>{name}</span>
          <small className="tile-go" aria-hidden="true">{kind === value ? '← Paste it in the box' : 'Tap to check this'}</small>
        </button>
      ))}
      {kind && <span className="tile-pointer" aria-hidden="true" style={{ '--at': KINDS.findIndex(item => item.kind === kind) } as CSSProperties} />}
    </div>
  );
}

function Intake({ kind, nonce }: { kind: IntakeKind | null; nonce: number }) {
  const [text, setText] = useState('');
  const [html, setHtml] = useState('');
  const [url, setUrl] = useState('');
  const [search, setSearch] = useState(false);
  const [working, setWorking] = useState(false);
  const [message, setMessage] = useState('');
  const abort = useRef<AbortController | null>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  const linkRef = useRef<HTMLInputElement>(null);
  const [pointed, setPointed] = useState<'text' | 'link' | null>(null);

  // A tile was picked: bring its box into view, focus it and mark it for a moment.
  useEffect(() => {
    if (!kind) return undefined;
    const target = kind === 'link' ? linkRef.current : textRef.current;
    if (!target) return undefined;
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    target.scrollIntoView?.({ behavior: still ? 'auto' : 'smooth', block: 'center' });
    target.focus({ preventScroll: true });
    setPointed(kind === 'link' ? 'link' : 'text');
    const timer = window.setTimeout(() => setPointed(null), 2400);
    return () => window.clearTimeout(timer);
  }, [kind, nonce]);
  const [textLabel, textHint] = TEXT_FIELD[kind && kind !== 'link' ? kind : 'sms'];

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const cleanText = text.trim();
    const cleanUrl = url.trim();
    const cleanHtml = html.trim();
    const isEmail = looksLikeEmail(cleanText);
    if (!cleanText && !cleanUrl && !cleanHtml) {
      setMessage("Add the message text, a link or a page's HTML to check.");
      return;
    }
    if (!isEmail && cleanText.length > TEXT_LIMIT) {
      setMessage(`Message text is limited to ${TEXT_LIMIT.toLocaleString()} characters. A whole email with its headers can be longer.`);
      return;
    }
    setMessage('');
    setWorking(true);
    abort.current = new AbortController();
    try {
      const result = await api.analyze({ text: isEmail ? '' : cleanText, email: isEmail ? cleanText : '', url: cleanUrl, html: cleanHtml, searchWeb: search, signal: abort.current.signal });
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
      <label className={`field${pointed === 'text' ? ' is-pointed' : ''}`}>
        <span className="field-name">{kind && kind !== 'link' ? textLabel : 'Message or email text'}{pointed === 'text' && <em className="paste-here">Paste it here</em>}</span>
        <textarea id="intake-text" ref={textRef} className="textarea resize-none" value={text} onChange={event => setText(event.target.value)} maxLength={1000000} rows={4}
          placeholder={kind && kind !== 'link' ? textHint : 'Paste a suspicious SMS, WhatsApp message or email. Links inside it are checked too. An email pasted with its headers is also read by the email model.'} />
      </label>
      <label className={`field${pointed === 'link' ? ' is-pointed' : ''}`}>
        <span className="field-name">Link{pointed === 'link' && <em className="paste-here">Paste it here</em>}</span>
        <input id="intake-link" ref={linkRef} type="url" value={url} onChange={event => setUrl(event.target.value)}
          placeholder={kind === 'link' ? 'Paste the link exactly as you got it, such as a short link from an SMS' : 'https://example.org/login'} />
      </label>
      <details className="field-details">
        <summary>Check a web page's HTML source</summary>
        <label className="field">Page HTML
          <textarea className="textarea resize-none" value={html} onChange={event => setHtml(event.target.value)} maxLength={2000000} rows={4} placeholder="Paste the page's source (View source). It is read as text only: never opened or run. Put the page's address in Link above if you know it." />
        </label>
      </details>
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
  const [kind, setKind] = useState<IntakeKind | null>(null);
  const [nonce, setNonce] = useState(0);
  const pick = (value: IntakeKind) => { setKind(value); setNonce(count => count + 1); };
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
        <KindTiles kind={kind} onPick={pick} />
        <div className="hero-form">
          <Intake kind={kind} nonce={nonce} />
          <Demos scenarios={scenarios} onReplay={startReplay} replayError={replayError} />
        </div>
      </div>
      <div className="home-below">
        <Recent cases={cases} />
      </div>
    </>
  );
}
