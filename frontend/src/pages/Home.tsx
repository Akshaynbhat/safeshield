import { IndianRupee, Link2, Mail, MessageSquareText, ShieldCheck, Upload } from 'lucide-react';
import { useEffect, useRef, useState, type CSSProperties, type DragEvent } from 'react';
import { api } from '../api.js';
import { utc } from '../lib/format';
import { caseHref, go } from '../lib/route';
import { readQrImage, type QrContent } from '../lib/qr';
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
const FIELD = /^[A-Za-z0-9][A-Za-z0-9-]*:/;
const KEY_FIELD = /^(from|subject):/i;

/**
 * An email pasted with its headers: it opens with a block of "Name: value" lines (folded lines start with a space)
 * up to the first blank line, with two or more fields, one of them From or Subject. Gmail's "Show original" puts
 * dozens of Received, ARC and DKIM lines before From, so the whole block is read, not only its first lines.
 */
export function looksLikeEmail(text: string): boolean {
  const lines = text.trimStart().split(/\r?\n/);
  let fields = 0;
  let key = false;
  for (const line of lines.slice(0, 2000)) {
    if (!line.trim()) break;
    if (/^[ \t]/.test(line) && fields) continue;
    if (!FIELD.test(line)) return false;
    fields += 1;
    key ||= KEY_FIELD.test(line);
  }
  return fields >= 2 && key;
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
  payment: ['Payment request', 'Paste the UPI collect request or message asking you to pay, or to "receive" money. Or drop a picture of the QR code below.'],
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

// What each tile asks for. Nothing picked yet: just the message box, which also takes an email or a bare link.
const SHOWS: Record<IntakeKind | 'any', { text: boolean; link: boolean; file: string | null }> = {
  any: { text: true, link: false, file: 'A photo or screenshot of a QR code, an email saved as .eml, a .txt file or a saved web page (.html).' },
  sms: { text: true, link: false, file: null },
  payment: { text: true, link: false, file: 'A photo or screenshot of the QR code (PNG or JPG). It is read on this device and never paid.' },
  email: { text: true, link: false, file: 'An email saved as .eml (in Gmail: ⋮ → Download message), or a .txt file.' },
  link: { text: false, link: true, file: 'A saved web page (.html).' },
};
const BARE_LINK = /^\s*(https?:\/\/\S+|(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(\/\S*)?)\s*$/i;

function Intake({ kind, nonce, onKind }: { kind: IntakeKind | null; nonce: number; onKind: (kind: IntakeKind) => void }) {
  const shows = SHOWS[kind ?? 'any'];
  const [text, setText] = useState('');
  const [html, setHtml] = useState('');
  const [url, setUrl] = useState('');
  const [working, setWorking] = useState<null | { search: boolean }>(null);
  const [message, setMessage] = useState('');
  const [dragging, setDragging] = useState(false);
  const [qr, setQr] = useState<QrContent | null>(null);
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
    // Only what this tile shows is sent, so a box hidden by switching tiles can't sneak into the check.
    let cleanText = shows.text ? given.text.trim() : '';
    let cleanUrl = shows.link ? given.url.trim() : '';
    const cleanHtml = shows.link ? given.html.trim() : '';
    if (!shows.link && BARE_LINK.test(cleanText)) { cleanUrl = cleanText; cleanText = ''; }
    const isEmail = looksLikeEmail(cleanText);
    if (!cleanText && !cleanUrl && !cleanHtml) {
      setMessage(shows.link ? "Paste the link, or a page's HTML, to check." : 'Paste the text to check.');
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


  const readFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.type.startsWith('image/') || /\.(png|jpe?g|gif|webp|heic|bmp)$/i.test(file.name)) {
      // A picture is read for a QR code, here in the browser. What the code holds goes into the box to be checked like
      // anything pasted: nothing in it is opened or paid.
      if (file.size > 15_000_000) { setMessage(`${file.name} is larger than 15 MB. Crop it to the QR code and try again.`); return; }
      let found: QrContent | null = null;
      try { found = await readQrImage(file); } catch { found = null; }
      if (!found) {
        setMessage(`No QR code could be read in ${file.name}. Crop the picture closer to the code, or copy the message's words and paste them here. Text in screenshots isn't read yet.`);
        return;
      }
      setQr(found);
      if (found.kind === 'link') { setUrl(found.content); onKind('link'); }
      else { setText(found.content); if (kind !== 'payment' && found.kind === 'upi') onKind('payment'); else if (kind === 'link') onKind('sms'); }
      setMessage('');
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
    // A file of the other kind moves you to the tile it belongs to, so it is never dropped silently.
    if (isPage) { setHtml(content); if (kind !== 'link') onKind('link'); }
    else { setText(content); if (kind === 'link' || kind === 'sms' || kind === 'payment') onKind(looksLikeEmail(content) ? 'email' : 'sms'); }
    setMessage(`${file.name} is in. Press Check it when you're ready.`);
  };

  const drop = (event: DragEvent<HTMLFormElement>) => {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) { void readFile(file); return; }
    const dropped = event.dataTransfer.getData('text/plain');
    if (dropped.trim()) {
      if (shows.link) setUrl(dropped.trim()); else setText(dropped);
    }
  };

  if (working) return <Working search={working.search} onCancel={() => abort.current?.abort()} />;

  return (
    <form className={`intake${dragging ? ' is-dragging' : ''}`} noValidate
      onSubmit={event => { event.preventDefault(); void run({ text, url, html }); }}
      onDragOver={event => { event.preventDefault(); setDragging(true); }}
      onDragLeave={event => { if (event.currentTarget === event.target) setDragging(false); }}
      onDrop={drop}>
      {shows.text && (
        <label className={`field${pointed === 'text' ? ' is-pointed' : ''}`}>
          <span className="field-name">{kind && kind !== 'link' ? textLabel : 'Message or email text'}{pointed === 'text' && <em className="paste-here">Paste it here</em>}</span>
          <textarea id="intake-text" ref={textRef} className="textarea resize-none" value={text} onChange={event => { setText(event.target.value); setQr(null); }} maxLength={1000000} rows={kind === 'email' ? 6 : 4}
            placeholder={kind && kind !== 'link' ? textHint : 'Paste a suspicious SMS, WhatsApp message, email or link. Links inside it are checked too.'} />
        </label>
      )}
      {shows.link && (
        <>
          <label className={`field${pointed === 'link' ? ' is-pointed' : ''}`}>
            <span className="field-name">Link{pointed === 'link' && <em className="paste-here">Paste it here</em>}</span>
            <input id="intake-link" ref={linkRef} type="text" inputMode="url" autoComplete="off" spellCheck={false} value={url} onChange={event => { setUrl(event.target.value); setQr(null); }}
              placeholder="Paste the link exactly as you got it, such as a short link from an SMS" />
          </label>
          <details className="field-details">
            <summary>Or check a web page's HTML source</summary>
            <label className="field">Page HTML
              <textarea className="textarea resize-none" value={html} onChange={event => setHtml(event.target.value)} maxLength={2000000} rows={4} placeholder="Paste the page's source (View source). It is read as text only: never opened or run. Put the page's address in Link above if you know it." />
            </label>
          </details>
        </>
      )}
      {shows.file && (
        <label className="drop">
          <Upload size={20} aria-hidden="true" />
          <span><strong>Or drop a file here</strong>, or choose one</span>
          <small>{shows.file}</small>
          <input type="file" accept={`${kind === 'link' || kind === 'email' ? '' : 'image/png,image/jpeg,image/webp,image/gif,image/bmp,'}.txt,.eml,.mbox,.html,.htm,text/plain,text/html,message/rfc822`}
            onChange={event => { void readFile(event.target.files?.[0]); event.target.value = ''; }} />
        </label>
      )}
      {qr && (
        <p className="qr-read" role="status">
          <strong>QR code read{qr.kind === 'upi' ? ': a UPI payment request' : qr.kind === 'link' ? ': a link' : ''}.</strong>{' '}
          It's in the {qr.kind === 'link' ? 'Link' : 'message'} box above. Press Check it. Don't pay or scan it in a payment app until you've seen the result.
        </p>
      )}
      {message && <Problem>{message}</Problem>}
      <div className="intake-go">
        <button type="submit" className="button button-primary button-large">Check it</button>
        <p className="fineprint">{shows.link
          ? 'The link is opened on our server, never on your phone, and compared with public sources.'
          : "If there's a link inside, it's opened on our server and compared with public sources. Nothing is opened on your phone."}</p>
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
      <a className="text-link" href="#/results">See all my results</a>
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
          <Intake kind={kind} nonce={nonce} onKind={setKind} />
          <Demos scenarios={scenarios} onReplay={startReplay} replayError={replayError} />
        </div>
      </div>
      <div className="home-below">
        <Recent cases={cases} />
      </div>
    </>
  );
}
