// Adds the right-click menu. The result window does the work, as a background worker can be
// stopped during a long check.
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: 'safeshield', title: 'Check with SafeShield', contexts: ['link', 'selection'] });
});

function openWindow() {
  chrome.windows.create({ url: chrome.runtime.getURL('result.html'), type: 'popup', width: 520, height: 720 });
}

chrome.contextMenus.onClicked.addListener(async info => {
  let item;
  if (info.selectionText) item = { kind: 'text', text: info.selectionText };
  else if (info.linkUrl) item = { kind: 'link', url: info.linkUrl };
  if (!item) return;
  await chrome.storage.session.set({ pending: item });
  openWindow();
});

chrome.action.onClicked.addListener(async () => {
  await chrome.storage.session.remove('pending');
  openWindow();
});

// Gmail (gmail.js) asks here, as a page script can't call the local server itself. The email goes only to the
// SafeShield server in the options; signed-in cases go to that user's results.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.type !== 'safeshield-check-email' || !sender.tab) return false;
  (async () => {
    const { api } = await chrome.storage.sync.get({ api: 'http://localhost:8010' });
    const links = /https?:\/\/\S/i.test(message.email);
    let response;
    try {
      response = await fetch(`${api}/api/cases/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: message.email, search_web: Boolean(message.openLinks && links) }),
        credentials: 'include',
      });
    } catch {
      reply({ error: `The SafeShield server isn't answering at ${api}. Start it (START_AI_VERSION.cmd) and reopen the email.` });
      return;
    }
    if (!response.ok) {
      let detail = `The server answered with error ${response.status}.`;
      try { const body = await response.json(); detail = typeof body.detail === 'string' ? body.detail : body.detail?.message || detail; } catch { /* keep the status */ }
      reply({ error: detail });
      return;
    }
    reply({ report: await response.json() });
  })();
  return true; // the reply comes later
});
