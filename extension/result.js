// Sends the content to the local SafeShield API and shows the result. Everything from the API or a
// page is set as plain text, never as HTML.
const API = 'http://localhost:8010';
const DASHBOARD = 'http://localhost:5183';
const $ = id => document.getElementById(id);
let current = null;

function verdict(report) {
  // Defined in verdict.js, which result.html loads first.
  const { tone, label } = trustfeedHeadline(report);
  return [tone, label];
}

const TONES = {
  fake: ['#ff4f8b', 'High risk', "Don't act on it until you've checked with the real organisation."],
  careful: ['#ffa94d', 'Be careful', 'Check with the real organisation before you act on it.'],
  unknown: ['#ffa94d', 'Suspicious', 'Not every check could finish, so treat it with care.'],
  real: ['#5fe0b0', 'No strong warning signs', 'Still verify anything that asks for money or codes.'],
};

function reasons(report) {
  const lines = [];
  (report.scam_analysis?.signs || []).slice(0, 3).forEach(sign => lines.push([true, sign.why]));
  (report.link_analysis?.signs || []).filter(sign => sign.strength !== 'context').slice(0, 3).forEach(sign => lines.push([true, sign.why]));
  if (!lines.length) lines.push([false, report.summary]);
  return lines;
}

function show(report) {
  const [tone, label] = verdict(report);
  const [colour, kicker, advice] = TONES[tone];
  document.documentElement.style.setProperty('--tone', colour);
  $('kicker').textContent = kicker;
  $('label').textContent = label;
  $('scores').replaceChildren(...trustfeedScores(report).map(({ value, label }) => {
    const tile = document.createElement('div');
    tile.className = 'tile';
    const number = document.createElement('b');
    number.textContent = value;
    const name = document.createElement('span');
    name.textContent = label;
    tile.append(number, name);
    return tile;
  }));
  $('risk').textContent = report.overall_risk;
  $('why').replaceChildren(...reasons(report).map(([bad, text]) => {
    const item = document.createElement('li');
    item.textContent = `${bad ? '✗' : '✓'} ${text}`;
    return item;
  }));
  const { flagged } = trustfeedHeadline(report);
  const isScam = flagged.includes('scam') || report.scam_analysis?.assessment === 'warning_signs_found';
  $('action').textContent = isScam ? "Don't pay, share a code or password, or click links in this message." : flagged.includes('link') ? "Don't open this link or enter any details." : advice;
  $('open').href = `${DASHBOARD}/#/case/${encodeURIComponent(report.case_id)}`;
  $('card').hidden = false;
}

async function readError(response) {
  try {
    const detail = (await response.json()).detail;
    return typeof detail === 'string' ? detail : detail?.message || `The server answered with error ${response.status}.`;
  } catch {
    return `The server answered with error ${response.status}.`;
  }
}

async function analyze(item, search) {
  const body = item.kind === 'link' ? { url: item.url } : { text: item.text };
  const request = fetch(`${API}/api/cases/analyze`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, search_web: search }), credentials: 'omit' });
  let response;
  try {
    response = await request;
  } catch {
    throw new Error(`The SafeShield server isn't answering at ${API}. Start it and try again.`);
  }
  if (!response.ok) throw new Error(await readError(response));
  return response.json();
}

async function run(item, search = false) {
  current = item;
  $('form').hidden = true;
  $('card').hidden = true;
  $('search').hidden = true;
  $('error').hidden = true;
  $('status').hidden = false;
  $('status').textContent = search ? 'Checking the live link and public sources. This can take up to 3 minutes.' : 'Checking it now. This can take up to a minute.';
  try {
    show(await analyze(item, search));
    $('search').hidden = search;
  } catch (problem) {
    $('error').textContent = problem.message;
    $('error').hidden = false;
  }
  $('status').hidden = true;
}

$('check').addEventListener('click', () => {
  const value = $('text').value.trim();
  if (!value) return;
  run(/^https?:\/\/\S+$/i.test(value) ? { kind: 'link', url: value } : { kind: 'text', text: value });
});
$('searchButton').addEventListener('click', () => run(current, true));

chrome.storage.session.get('pending').then(({ pending }) => {
  if (pending) {
    chrome.storage.session.remove('pending');
    run(pending);
  } else {
    $('form').hidden = false;
  }
});
