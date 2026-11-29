// The Gmail logic that needs no browser: reading Gmail's "Show original" page, building an email from what is on
// screen when that isn't available, and turning a SafeShield result into the card's words.
// frontend/src/lib/gmail.test.ts runs this file. Loaded as a classic script, so it defines globals and exports nothing.

/* eslint-disable no-unused-vars */

/** Gmail's per-account key (ik), needed to ask for a message's original. Read from the page's own data or links. */
function safeshieldGmailKey(html) {
  const fromGlobals = /GLOBALS\s*=\s*\[(?:[^,\]]*,){9}\s*"([0-9a-f]{8,12})"/.exec(html);
  if (fromGlobals) return fromGlobals[1];
  const fromLink = /[?&]ik=([0-9a-f]{8,12})(?:&|")/.exec(html);
  return fromLink ? fromLink[1] : null;
}

/** The address of a message's original, with every header, as Gmail's "Show original" opens it. */
function safeshieldOriginalUrl(location, key, messageId) {
  const account = /\/mail\/u\/(\d+)/.exec(location.pathname);
  const id = String(messageId).replace(/^#/, '');
  const permanent = id.startsWith('msg-') ? `permmsgid=${encodeURIComponent(id)}` : `th=${encodeURIComponent(id)}`;
  return `${location.origin}/mail/u/${account ? account[1] : 0}/?ik=${encodeURIComponent(key)}&view=om&${permanent}`;
}

/** The raw message from the "Show original" page: Gmail puts it in a <pre> as text. */
function safeshieldRawFromOriginal(html, parse) {
  const doc = parse(html);
  const pre = doc.querySelector('#raw_message_text, pre.raw_message_text, pre');
  const raw = pre ? pre.textContent : '';
  return /^\s*[A-Za-z][A-Za-z0-9-]*:/.test(raw) && /\n(from|subject):/i.test(`\n${raw}`) ? raw : null;
}

/** An email from what Gmail shows, when the original can't be read: no server records, so the sender can't be confirmed. */
function safeshieldEmailFromScreen({ fromName, fromAddress, subject, body, links }) {
  const from = fromName ? `${fromName.replace(/[<>"\r\n]/g, '')} <${fromAddress}>` : fromAddress;
  const linkLines = (links || []).filter(Boolean).slice(0, 20).map(href => `<${href}>`).join('\n');
  return `From: ${from}\nSubject: ${(subject || '').replace(/[\r\n]+/g, ' ')}\n\n${body || ''}${linkLines ? `\n\n${linkLines}` : ''}`;
}

const SAFESHIELD_CLASS = { likely_safe: 'Safe', suspicious: 'Suspicious', potentially_fraudulent: 'Potentially fraudulent', inconclusive: 'Suspicious' };
const SAFESHIELD_LEVEL = { low: 'Low risk', moderate: 'Medium risk', high: 'High risk', critical: 'Critical risk', inconclusive: 'Medium risk' };
const SAFESHIELD_TONE = { likely_safe: 'safe', suspicious: 'caution', potentially_fraudulent: 'danger', inconclusive: 'caution' };

/** What the card shows for a result: the class, the score out of 100, the level and up to three reasons. */
function safeshieldCard(report) {
  const final = report.final_assessment || {};
  let kind = report.classification || final.classification || 'suspicious';
  if (kind === 'inconclusive') kind = 'suspicious';
  const level = final.risk_level || report.overall_risk || 'moderate';
  const score = final.risk_score != null ? Math.round(final.risk_score * 100) : null;
  const reasons = [];
  const add = text => { if (text && !reasons.includes(text) && reasons.length < 3) reasons.push(text); };
  const sender = report.sender_check;
  if (sender && ['spoofed', 'impersonation', 'verified'].includes(sender.status)) add(sender.why);
  (report.scam_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 2).forEach(sign => add(sign.why));
  (report.link_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 1).forEach(sign => add(sign.why));
  const ai = report.contextual_analysis;
  if (ai?.is_language_model && ai.verdict_reason && (ai.verdict === 'likely_safe') === (kind === 'likely_safe')) add(ai.verdict_reason);
  if (!reasons.length) add(final.explanation || report.summary);
  const action = (report.safety_recommendations || [])[0]?.action || '';
  return {
    kind, tone: SAFESHIELD_TONE[kind] || 'caution', title: SAFESHIELD_CLASS[kind] || 'Suspicious',
    level: SAFESHIELD_LEVEL[level] || 'Medium risk', score, reasons, action,
    sender: sender ? (sender.authenticated ? 'Sender confirmed by the mail server' : sender.status === 'ordinary' ? 'Sender not confirmed' : null) : null,
    caseId: report.case_id,
  };
}
