import { IndianRupee, Link2, Mail, MessageSquareText, ShieldCheck, Upload } from 'lucide-react';
import { useEffect, useRef, useState, type CSSProperties, type DragEvent } from 'react';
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
        <p className="working-time">{Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, '0')} so far. {search ? 'Checking the link and public sources can take up to 3 minutes.' : 'This usually takes under a minute.'}</p>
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

/** A link anywhere in what was given: the Link box, or an address inside the message, email or page. */
export function hasLink(url: string, ...texts: string[]): boolean {
  return Boolean(url.trim()) || texts.some(text => /\bhttps?:\/\/\S|\bwww\.[a-z0-9-]+\.[a-z]/i.test(text));
}

// Read as text and checked; anything else (a picture, a PDF, an Outlook .msg) is turned away with a reason.
const PAGE_FILE = /\.(html?|xhtml)$/i;
const TEXT_FILE = /\.(txt|eml|mbox|text)$/i;
const AUTO_START_MS = 900;

function Intake({ kind, nonce }: { kind: IntakeKind | null; nonce: number }) {
  const [text, setText] = useState('');
  const [html, setHtml] = useState('');
  const [url, setUrl] = useState('');
  const [working, setWorking] = useState<null | { search: boolean }>(null);
  const [message, setMessage] = useState('');
  const [dragging, setDragging] = useState(false);
  const [autoStart, setAutoStart] = useState(0);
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

  const run = async (given: { text: string; url: string; html: string }) => {
    setAutoStart(0);
    const cleanText = given.text.trim();
    const cleanUrl = given.url.trim();
    const cleanHtml = given.html.trim();
    const isEmail = looksLikeEmail(cleanText);
    if (!cleanText && !cleanUrl && !cleanHtml) {
      setMessage("Add the message text, a link or a page's HTML to check.");
      return;
    }
    if (!isEmail && cleanText.length > TEXT_LIMIT) {
      setMessage(`Message text is limited to ${TEXT_LIMIT.toLocaleString()} characters. A whole email with its headers can be longer.`);
      return;
    }
    // Links get the full treatment without asking: opened on the server, redirects followed, the domain looked up and
    // the wording compared with public sources. Text with no link stays on this server.
    const search = hasLink(cleanUrl, cleanText, cleanHtml);
    setMessage('');
    setWorking({ search });
    abort.current = new AbortController();
    try {
      const result = await api.analyze({ text: isEmail ? '' : cleanText, email: isEmail ? cleanText : '', url: cleanUrl, html: cleanHtml, searchWeb: search, signal: abort.current.signal });
      rememberResult(result);
      go(caseHref(result.case_id));
    } catch (error) {
      setMessage((error as Error).message);
    } finally {
      setWorking(null);
    }
  };

  // A paste or a dropped file starts the check by itself, after a short pause so a second paste or a few typed words
  // can join it. Typing alone never starts it: that waits for the button or Enter in the link box.
  useEffect(() => {
    if (!autoStart) return undefined;
    const timer = window.setTimeout(() => { void run({ text, url, html }); }, AUTO_START_MS);
    return () => window.clearTimeout(timer);
  }, [autoStart, text, url, html]);
  const startSoon = () => setAutoStart(count => count + 1);

  const readFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.type.startsWith('image/') || /\.(png|jpe?g|gif|webp|heic|bmp)$/i.test(file.name)) {
      setMessage("Pictures and screenshots can't be checked yet. Copy the message's words or the link and paste them here.");
      return;
    }
    const isPage = PAGE_FILE.test(file.name) || file.type === 'text/html';
    if (!isPage && !TEXT_FILE.test(file.name) && !file.type.startsWith('text/') && file.type !== 'message/rfc822') {
      setMessage(`${file.name} can't be read here. Use a .txt or .eml file, a saved web page (.html), or paste the text.`);
      return;
    }
    if (file.size > 2_000_000) {
      setMessage(`${file.name} is larger than 2 MB. Paste the part you want checked instead.`);
      return;
    }
    const content = await file.text();
    if (isPage) setHtml(content); else setText(content);
    setMessage('');
    startSoon();
  };

  const drop = (event: DragEvent<HTMLFormElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) { void readFile(file); return; }
    const dropped = event.dataTransfer.getData('text/plain');
    if (dropped.trim()) {
      if (/^\s*https?:\/\/\S+\s*$/i.test(dropped)) setUrl(dropped.trim()); else setText(dropped);
      startSoon();
    }
  };

  if (working) return <Working search={working.search} onCancel={() => { abort.current?.abort(); setAutoStart(0); }} />;

  return (
    <form className={`intake${dragging ? ' is-dragging' : ''}`} noValidate
      onSubmit={event => { event.preventDefault(); void run({ text, url, html }); }}
      onDragOver={event => { event.preventDefault(); setDragging(true); }}
      onDragLeave={event => { if (event.currentTarget === event.target) setDragging(false); }}
      onDrop={drop}>
      <label className={`field${pointed === 'text' ? ' is-pointed' : ''}`}>
        <span className="field-name">{kind && kind !== 'link' ? textLabel : 'Message or email text'}{pointed === 'text' && <em className="paste-here">Paste it here</em>}</span>
        <textarea id="intake-text" ref={textRef} className="textarea resize-none" value={text} onChange={event => setText(event.target.value)} onPaste={startSoon} maxLength={1000000} rows={4}
          placeholder={kind && kind !== 'link' ? textHint : 'Paste a suspicious SMS, WhatsApp message or email and the check starts by itself. Links inside it are checked too.'} />
      </label>
      <label className={`field${pointed === 'link' ? ' is-pointed' : ''}`}>
        <span className="field-name">Link{pointed === 'link' && <em className="paste-here">Paste it here</em>}</span>
        <input id="intake-link" ref={linkRef} type="url" value={url} onChange={event => setUrl(event.target.value)} onPaste={startSoon}
          placeholder={kind === 'link' ? 'Paste the link exactly as you got it, such as a short link from an SMS' : 'https://example.org/login'} />
      </label>
      <details className="field-details">
        <summary>Check a web page's HTML source</summary>
        <label className="field">Page HTML
          <textarea className="textarea resize-none" value={html} onChange={event => setHtml(event.target.value)} onPaste={startSoon} maxLength={2000000} rows={4} placeholder="Paste the page's source (View source). It is read as text only: never opened or run. Put the page's address in Link above if you know it." />
        </label>
      </details>
      <label className="drop">
        <Upload size={20} aria-hidden="true" />
        <span><strong>Or drop a file here</strong>, or choose one</span>
        <small>An email saved as .eml, a .txt file or a saved web page (.html). It's checked as soon as it's in.</small>
        <input type="file" accept=".txt,.eml,.mbox,.html,.htm,text/plain,text/html,message/rfc822" onChange={event => { void readFile(event.target.files?.[0]); event.target.value = ''; }} />
      </label>
      {message && <Problem>{message}</Problem>}
      <div className="intake-go">
        <button type="submit" className="button button-primary button-large">Check it</button>
        <p className="fineprint">Pasting starts the check by itself. If there's a link, it's also opened on our server and compared with public sources. Nothing is opened on your phone.</p>
      </div>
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
