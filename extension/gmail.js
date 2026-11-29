// Runs inside Gmail. When an email is open, it reads that email (with its headers, from Gmail's own "Show original"),
// asks the local SafeShield server about it through the background worker, and shows the result in a card at the side.
// Nothing is sent anywhere but the SafeShield server set in the options (http://localhost:8010 by default).
// Everything from Gmail or the server is set as text, never as HTML.

(() => {
  const CHECKED = new Map(); // message id -> card, so reopening an email doesn't check it again
  let current = null;
  let host = null;
  let root = null;
  let hidden = false;

  const settings = () => chrome.storage.sync.get({ dashboard: 'http://localhost:5183', auto: true, openLinks: false });

  function openMessage() {
    // The expanded messages of the open thread carry an id and a body; the last one is the one being read.
    const messages = [...document.querySelectorAll('[data-message-id]')].filter(node => node.querySelector('.a3s'));
    return messages[messages.length - 1] || null;
  }

  function fromScreen(node) {
    const sender = node.querySelector('span.gD[email], span[email]');
    const body = node.querySelector('.a3s');
    const links = [...(body ? body.querySelectorAll('a[href]') : [])].map(link => {
      try {
        const url = new URL(link.href);
        // Gmail wraps outside links as google.com/url?q=<the real address>.
        return url.hostname.endsWith('google.com') && url.pathname === '/url' ? url.searchParams.get('q') || link.href : link.href;
      } catch { return null; }
    });
    return safeshieldEmailFromScreen({
      fromName: sender?.getAttribute('name') || sender?.textContent || '',
      fromAddress: sender?.getAttribute('email') || '',
      subject: document.querySelector('h2.hP')?.textContent || '',
      body: body?.innerText || '',
      links,
    });
  }

  async function original(id) {
    const key = safeshieldGmailKey([...document.scripts].map(script => script.textContent).join('\n'))
      || safeshieldGmailKey(document.documentElement.innerHTML.slice(0, 2_000_000));
    if (!key) return null;
    try {
      const response = await fetch(safeshieldOriginalUrl(location, key, id), { credentials: 'include' });
      if (!response.ok) return null;
      return safeshieldRawFromOriginal(await response.text(), html => new DOMParser().parseFromString(html, 'text/html'));
    } catch {
      return null;
    }
  }

  async function check(node) {
    const id = node.getAttribute('data-message-id') || node.getAttribute('data-legacy-message-id');
    if (!id || id === current) return;
    current = id;
    hidden = false;
    if (CHECKED.has(id)) { render({ card: CHECKED.get(id) }); return; }
    const options = await settings();
    if (!options.auto) { render({ idle: true }); return; }
    render({ status: 'Checking this email…' });
    const raw = (await original(id)) || fromScreen(node);
    const answer = await chrome.runtime.sendMessage({ type: 'safeshield-check-email', email: raw, openLinks: options.openLinks });
    if (id !== current) return; // the user moved on while it was checking
    if (!answer || answer.error) { render({ error: answer?.error || 'The SafeShield extension stopped. Reload Gmail and try again.' }); return; }
    const card = { ...safeshieldCard(answer.report), dashboard: options.dashboard, fromHeaders: raw.includes('Authentication-Results') };
    CHECKED.set(id, card);
    render({ card });
  }

  // --- The card ---------------------------------------------------------------------------------------------------
  const STYLE = `
    :host { all: initial; }
    .card { position: fixed; right: 18px; top: 84px; z-index: 2147483000; width: 320px; max-height: calc(100vh - 110px); overflow: auto;
      font: 14px/1.5 'Segoe UI', system-ui, sans-serif; color: #1d1b1a; background: #fffaf0; border: 3px solid #1d1b1a; border-radius: 4px;
      box-shadow: 5px 5px 0 #1d1b1a; }
    .bar { display: flex; align-items: center; justify-content: space-between; padding: 6px 10px; background: #1d1b1a; color: #f2b134;
      font: 900 13px/1.2 'Arial Black', 'Segoe UI', sans-serif; letter-spacing: .04em; text-transform: uppercase; }
    .bar button { border: 0; background: none; color: #fffaf0; font: 700 16px/1 sans-serif; cursor: pointer; padding: 2px 6px; }
    .body { padding: 12px 14px 14px; display: grid; gap: 8px; }
    .title { font: 900 22px/1.05 'Arial Black', 'Segoe UI', sans-serif; text-transform: uppercase; color: var(--tone); }
    .score { display: flex; align-items: baseline; gap: 8px; }
    .score b { font: 900 30px/1 'Arial Black', 'Segoe UI', sans-serif; }
    .pill { margin-left: auto; padding: 1px 9px; border: 2px solid #1d1b1a; border-radius: 999px; font-weight: 700; font-size: 12px; background: var(--soft); }
    .track { position: relative; height: 10px; display: flex; border: 2px solid #1d1b1a; }
    .track i { flex: 1; } .track i:nth-child(1) { flex: 30; background: #7fbf8f; } .track i:nth-child(2) { flex: 30; background: #f2b134; }
    .track i:nth-child(3) { flex: 20; background: #e2724f; } .track i:nth-child(4) { flex: 20; background: #c8302a; }
    .marker { position: absolute; top: -5px; width: 6px; height: 16px; margin-left: -3px; background: #1d1b1a; border: 1px solid #fffaf0; }
    ul { margin: 0; padding-left: 18px; display: grid; gap: 4px; }
    .todo { padding: 8px 10px; background: var(--soft); border: 2px solid #1d1b1a; }
    .meta { color: #5d544a; font-size: 12px; }
    a { color: #b3261e; font-weight: 700; }
    .status { display: flex; gap: 8px; align-items: center; }
    .spin { width: 14px; height: 14px; border: 3px solid #f2b134; border-top-color: transparent; border-radius: 50%; animation: s 1s linear infinite; }
    @keyframes s { to { transform: rotate(360deg); } }
    @media (prefers-reduced-motion: reduce) { .spin { animation: none; } }
    .tab { position: fixed; right: 0; top: 140px; z-index: 2147483000; writing-mode: vertical-rl; padding: 10px 6px; border: 3px solid #1d1b1a;
      border-right: 0; background: var(--tone, #1d1b1a); color: #fffaf0; font: 900 12px/1 'Arial Black', sans-serif; cursor: pointer; }
  `;
  const TONES = { safe: ['#2b7448', '#e2efdf'], caution: ['#7d5200', '#fdefc9'], danger: ['#c8302a', '#fbe4dd'] };

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([key, value]) => (key === 'class' ? (node.className = value) : node.setAttribute(key, value)));
    node.append(...children.filter(child => child != null));
    return node;
  }

  function render(state) {
    if (!host) {
      host = document.createElement('safeshield-card');
      root = host.attachShadow({ mode: 'closed' });
      document.documentElement.append(host);
    }
    const [tone, soft] = TONES[state.card?.tone] || ['#1d1b1a', '#f1e4cc'];
    host.style.setProperty('--tone', tone);
    host.style.setProperty('--soft', soft);
    const style = el('style');
    style.textContent = STYLE;
    if (hidden) {
      const tab = el('button', { class: 'tab', title: 'Show the SafeShield result' }, state.card ? `${state.card.title} · ${state.card.score ?? '–'}` : 'SafeShield');
      tab.addEventListener('click', () => { hidden = false; render(state); });
      root.replaceChildren(style, tab);
      return;
    }
    const close = el('button', { title: 'Hide' }, '×');
    close.addEventListener('click', () => { hidden = true; render(state); });
    const body = el('div', { class: 'body' });
    if (state.status) body.append(el('div', { class: 'status' }, el('span', { class: 'spin' }), state.status));
    if (state.error) body.append(el('div', { class: 'todo' }, state.error));
    if (state.idle) body.append(el('div', {}, 'Automatic checks are off. Turn them on in the SafeShield extension options.'));
    if (state.card) {
      const card = state.card;
      const marker = el('span', { class: 'marker' });
      marker.style.left = `${Math.min(99, Math.max(1, card.score ?? 50))}%`;
      body.append(
        el('div', { class: 'title' }, card.title),
        el('div', { class: 'score' }, el('b', {}, card.score == null ? '–' : String(card.score)), el('span', {}, '/ 100'), el('span', { class: 'pill' }, card.level)),
        el('div', { class: 'track' }, el('i'), el('i'), el('i'), el('i'), card.score == null ? null : marker),
        el('ul', {}, ...card.reasons.map(text => el('li', {}, text))),
        card.action ? el('div', { class: 'todo' }, el('strong', {}, 'What to do: '), card.action) : null,
        el('div', { class: 'meta' }, card.sender || '', card.fromHeaders ? '' : ' Read from the screen, without the mail server\'s records.'),
        el('a', { href: `${card.dashboard}/#/case/${encodeURIComponent(card.caseId)}`, target: '_blank', rel: 'noopener' }, 'Open the full result →'),
      );
    }
    root.replaceChildren(style, el('div', { class: 'card', role: 'complementary', 'aria-label': 'SafeShield result' }, el('div', { class: 'bar' }, 'SafeShield', close), body));
  }

  // Gmail is one page that redraws itself: watch for an email being opened, and clear the card when none is.
  let pending = null;
  new MutationObserver(() => {
    clearTimeout(pending);
    pending = setTimeout(() => {
      const node = openMessage();
      if (node) check(node);
      else if (current) { current = null; if (host) root.replaceChildren(); }
    }, 400);
  }).observe(document.body, { childList: true, subtree: true });
})();
