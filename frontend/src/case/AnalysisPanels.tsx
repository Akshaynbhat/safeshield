import { scoreText } from '../lib/format';
import { SOURCE_WORDS } from '../lib/headline';
import type { AnalysisResponse, ContentModelReading, ExplanationCheck, LinkPart, PaymentRequest, UnifiedRisk } from '../types';
import { Limits, Lines, Section } from '../ui/ui';

const HOST_WORDS: Record<string, string> = {
  shortener: 'A short link, which hides where it goes.',
  user_content: "A shared platform. The page's author isn't the platform's owner, so its good name says nothing about the page.",
  popular: "One operator's own site, on one of the most visited domains. Still checked, as popular doesn't mean safe.",
  vetted: 'A registry that only gives names to checked bodies. Such a site can still be hacked.',
  ordinary: 'No particular reputation is known.',
};
const PART_WORDS: Record<string, string> = { complete: 'Checked', unavailable: 'Not checked', not_applicable: 'Does not apply' };

function PartRow({ label, part, result }: { label: string; part: LinkPart; result?: string | null }) {
  return (
    <tr>
      <th scope="row">{label}</th>
      <td>{PART_WORDS[part.status] || part.status}</td>
      <td>{part.status === 'complete' ? result || 'Nothing to note.' : part.reason || 'No reason was given.'}</td>
    </tr>
  );
}

/** Page titles and hosts come from outside sites, and React shows them as plain text. */
export function LinkPanel({ report }: { report: AnalysisResponse }) {
  const link = report.link_analysis;
  if (!link) return null;
  const { lookalike, redirects, domain, page, official, threat_lists: threats } = link;
  const asks = [page.asks_for_login && 'a password', page.asks_for_payment && 'card or account details', page.asks_for_code && 'a code'].filter(Boolean);
  const pageResult = [page.title && `Title: ${page.title}`, asks.length ? `Asks for ${asks.join(', ')}.` : 'No sign-in or payment fields seen.', page.form_posts_to.length ? `Form sends to ${page.form_posts_to.join(', ')}.` : ''].filter(Boolean).join(' ');
  return (
    <Section title={`Link check: ${link.requested_host}`} kind="observed" lead="A warning sign is a reason to look closer, not proof. A part that wasn't checked hasn't found anything either way.">
      {link.signs.length
        ? <Lines items={link.signs.map(sign => `${sign.strength === 'strong' ? 'Strong sign' : sign.strength === 'context' ? 'Context, not scored' : 'Weak sign'}: ${sign.why}`)} className="lines lines-concern" />
        : <p>No warning signs found. That doesn't make the link safe.</p>}
      <div className="table-scroll">
        <table className="table">
          <thead><tr><th>Part</th><th>State</th><th>Result</th></tr></thead>
          <tbody>
            <PartRow
              label="Lookalike domain"
              part={lookalike}
              result={lookalike.brand ? `${lookalike.host} ${lookalike.how} ${lookalike.brand}.` : lookalike.owned_by ? `Belongs to ${lookalike.owned_by}.` : 'No imitation of a listed name.'}
            />
            <PartRow label="Redirects" part={redirects} result={redirects.hops.map(hop => hop.host).join(' → ') || null} />
            <PartRow label="Domain age" part={domain} result={domain.age_days != null ? `${domain.domain}, registered ${domain.registered_on}, ${domain.age_days} days ago.` : null} />
            <PartRow label="Page" part={page} result={pageResult} />
            <PartRow
              label="Official site"
              part={official}
              result={official.official_domain ? `Compared with ${official.official_domain}: title overlap ${official.title_similarity}, text overlap ${official.text_similarity}.` : null}
            />
            <PartRow label="Threat lists" part={threats} />
            <tr>
              <th scope="row">Who publishes here</th>
              <td>Checked</td>
              <td>{HOST_WORDS[link.host_kind || ''] || 'Not classified.'}{link.host_operator ? ` (${link.host_operator})` : ''}</td>
            </tr>
            <tr>
              <th scope="row">URL model</th>
              <td>{link.url_model_score != null ? 'Checked' : 'Not checked'}</td>
              <td>
                {link.url_model_score != null
                  ? `${(link.url_model_score * 100).toFixed(1)} out of 100 from the whole address. Calibrated where half the links are phishing, so it isn't the chance that this one is. ${link.url_model_counts ? 'High enough to count.' : 'Not high enough to count.'}`
                  : link.address_unjudgeable ? "The address holds no evidence, so the model wasn't used."
                  : 'The URL model did not run on this server.'}
              </td>
            </tr>
            {link.url_classifier && (
              <tr>
                <th scope="row">Dedicated URL model</th>
                <td>{link.url_classifier.status === 'complete' ? 'Checked' : 'Not checked'}</td>
                <td>
                  {link.url_classifier.status === 'complete'
                    ? `${link.url_classifier.prediction}: ${((link.url_classifier.risk_score ?? 0) * 100).toFixed(1)} out of 100 (${link.url_classifier.model_version}). ${link.url_classifier.note || ''}`
                    : link.url_classifier.reason || 'Not run.'}
                  {link.url_classifier.evidence.length > 0 && <ul className="fineprint">{link.url_classifier.evidence.slice(0, 4).map(item => <li key={item}>{item}</li>)}</ul>}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <Limits items={link.limitations} />
    </Section>
  );
}

const READING_WORDS: Record<string, string> = { phishing: 'Reads as phishing', suspicious: 'Reads as suspicious', not_phishing: 'Nothing that reads as phishing' };

function ContentReading({ title, reading, read }: { title: string; reading: ContentModelReading; read: string[] }) {
  return (
    <Section title={title} kind="estimate" lead="Shown, not scored: measured on public datasets, not on this app's own checks. A warning holds the result for a person's review; it doesn't raise the risk level.">
      {reading.status === 'complete' ? (
        <p>
          <strong>{READING_WORDS[reading.prediction || ''] || reading.prediction}: </strong>
          {((reading.risk_score ?? 0) * 100).toFixed(1)} out of 100 ({reading.model_version}). It ranks how alike this is to the phishing it learnt from; it isn't the chance that this one is phishing.
        </p>
      ) : <p>Not checked. {reading.reason || ''}</p>}
      {read.length > 0 && <p className="fineprint">Read: {read.join(' · ')}</p>}
      {reading.indicators.length > 0 && <Lines items={reading.indicators} className="lines lines-concern" />}
      {reading.evidence.length > 0 && <Lines items={reading.evidence} />}
      <Limits items={reading.uncertainty} />
    </Section>
  );
}

/** The email model and the website HTML model. Subjects, senders, titles and addresses come from outside and are shown as text. */
const LINK_AI_WORDS: Record<string, string> = {
  phishing: 'Reads as a phishing page', suspicious: 'Reads as suspicious', legitimate: 'Reads as a legitimate page', unclear: "Couldn't tell from the page",
};

/** The AI's reading of the opened page. Its words come from a model, so they are shown as plain text. */
export function LinkAIPanel({ report }: { report: AnalysisResponse }) {
  const reading = report.link_ai;
  if (!reading) return null;
  const brand = reading.impersonated_brand
    ? reading.brand_verified === false ? null
      : `Imitates ${reading.impersonated_brand}${reading.brand_verified ? ', and the link is not on its official domains' : ' (not a brand on our list, so not checked)'}.`
    : null;
  return (
    <Section title="AI reading of the page" kind="estimate" lead="Shown, not scored: a language model read the opened page and the checks' findings. It hasn't been measured on labelled pages yet, so it can hold a result for review but never sets the score.">
      {reading.status === 'complete' ? (
        <p>
          <strong>{LINK_AI_WORDS[reading.verdict || ''] || reading.verdict}</strong>
          {reading.confidence != null ? ` (${Math.round(reading.confidence * 100)}% confident, ${reading.model}).` : '.'}
          {reading.holds_low ? ' This holds the result for a person to review.' : ''}
        </p>
      ) : <p>Not read. {reading.reason || ''}</p>}
      {brand && <p>{brand}</p>}
      {reading.reasons.length > 0 && <Lines items={reading.reasons} className={reading.holds_low ? 'lines lines-concern' : 'lines'} />}
      {reading.note && <p className="fineprint">{reading.note}</p>}
      {reading.injection_suspected && <p className="fineprint">The page seemed written to steer an automated reader, so this reading isn't relied on.</p>}
      <Limits items={reading.limitations} />
    </Section>
  );
}

export function ContentModelPanels({ report }: { report: AnalysisResponse }) {
  const email = report.email_analysis;
  const page = report.page_analysis;
  if (!email && !page) return null;
  return (
    <>
      {email && <ContentReading title="Email model" reading={email} read={[email.subject && `Subject: ${email.subject}`, email.sender && `From: ${email.sender}`, email.links.length ? `${email.links.length} link(s)` : ''].filter(Boolean)} />}
      {page && <ContentReading title="Website HTML model" reading={page} read={[page.title && `Title: ${page.title}`, page.url ? `Address: ${page.url}` : 'Address not given'].filter(Boolean)} />}
    </>
  );
}

function rupees(amount?: string | null) {
  return amount ? `₹${amount}` : 'an amount not given';
}

/** What paying or approving one request would do. IDs, names and notes come from the message and are shown as text. */
export function describePayment(item: PaymentRequest): string {
  const named = item.payee_name ? `, which calls itself “${item.payee_name}”` : '';
  const who = item.payee_id ? `${item.payee_id}${named}` : 'an ID not given';
  const kind = item.merchant ? ' (a merchant)' : item.personal ? ' (a personal ID)' : '';
  switch (item.kind) {
    case 'collect_link':
      return `A collect request: approving it sends ${rupees(item.amount)} from your account to ${who}${kind}. It never brings money in.`;
    case 'collect_notice':
      return `A money request for ${rupees(item.amount)}. Approving it sends your money out; it never brings money in.`;
    case 'mandate_link':
      return `A standing payment (mandate) to ${who}${kind}: approving it lets them take ${rupees(item.amount)}, possibly again and again.`;
    case 'upi_id':
      return `A UPI ID to pay: ${who}${item.amount ? `, with ${rupees(item.amount)} mentioned nearby` : ''}.`;
    default:
      return `Paying this sends ${rupees(item.amount)} to ${who}${kind}${item.note ? `, with the note “${item.note}”` : ''}.`;
  }
}

/** UPI requests found in the message, and how to check one before paying. */
export function PaymentPanel({ report }: { report: AnalysisResponse }) {
  const requests = report.scam_analysis?.payment_requests || [];
  if (!requests.length) return null;
  return (
    <Section title="Payment requests" kind="observed" lead="UPI requests read from the message. Who owns a UPI ID can't be checked from here; the warning signs above say what didn't fit.">
      <ul className="lines">
        {requests.map((item, index) => (
          <li key={`${item.kind}-${item.payee_id || index}`}>
            {describePayment(item)}
            {item.notes.map(note => <span key={note} className="fineprint"> {note}</span>)}
          </li>
        ))}
      </ul>
      <p className="fineprint">
        Before you pay, read the name your UPI app shows: since 30 June 2025 apps must show the payee's bank-registered name (NPCI). If it isn't who you
        expected, stop. You never need to pay, scan a QR code or enter your UPI PIN to receive money, and the police, CBI, RBI or courts never take money over UPI.
      </p>
    </Section>
  );
}

export function ScamPanel({ report }: { report: AnalysisResponse }) {
  const scam = report.scam_analysis;
  if (!scam) return null;
  const sources = scam.sources || [];
  const read = sources.map(item => `${SOURCE_WORDS[item.source] || item.source} (${item.characters} characters${item.confidence != null ? `, OCR confidence ${item.confidence.toFixed(0)} of 100${item.uncertain ? ', low' : ''}` : ''})`);
  return (
    <Section title="Scam message checks" kind="observed" lead={read.length ? `Read: ${read.join('; ')}.` : undefined}>
      {scam.signs.length
        ? <Lines
            items={scam.signs.map(sign => `${sign.strength === 'strong' ? 'Strong' : 'Weak'} (${sign.category.replaceAll('_', ' ')}): ${sign.why} Found${sign.source && sign.source !== 'user_text' ? ` in ${SOURCE_WORDS[sign.source] || sign.source}` : ''}: “${sign.quote}”`)}
            className="lines lines-concern"
          />
        : <p>No rule matched. Scammers change their wording, so this doesn't show it's safe.</p>}
      {scam.scam_score != null && (
        <p><strong>Scam risk score: </strong>{(scam.scam_score * 100).toFixed(1)} out of 100. {scam.score_meaning}</p>
      )}
      {(scam.factors || []).length > 0 && (
        <div className="table-scroll">
          <table className="table">
            <thead><tr><th>What moved the score</th><th>Effect (log-odds)</th></tr></thead>
            <tbody>
              {(scam.factors || []).map(item => (
                <tr key={item.name}><th scope="row">{item.label}</th><td>{item.effect > 0 ? '+' : ''}{item.effect.toFixed(2)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {(scam.influences || []).length > 0 && (
        <>
          <p><strong>Where the model's score comes from. </strong>Each part as the model scores it when it reads nothing else.</p>
          <Lines items={(scam.influences || []).map(item => `${(item.alone * 100).toFixed(0)} out of 100: “${item.quote}”`)} />
        </>
      )}
      {scam.nothing_asked && <p>It has no link, number, money, account, prize, threat or request in it, so its wording alone isn't counted.</p>}
      {scam.too_little_text && <p>There are too few words to judge.</p>}
      <p>
        <strong>Scam-message model: </strong>
        {scam.model_status === 'complete' && scam.model_score != null
          ? `its own score is ${(scam.model_score * 100).toFixed(1)} out of 100, which isn't a probability (${scam.model_id}).`
          : `did not run. ${scam.model_reason || ''}`}
      </p>
      {scam.model_results_file && <p className="fineprint">Measured results: <span className="mono">{scam.model_results_file}</span></p>}
      {(report.extracted_urls || []).length > 0 && (
        <p><strong>Links found in the message: </strong>{(report.extracted_urls || []).join(', ')}</p>
      )}
      <Limits items={scam.limitations} />
    </Section>
  );
}

/** Pictures and notes a check attaches, such as suspicious frames and regions. Only inline images are shown. */
export function CheckArtifacts({ check }: { check: ExplanationCheck }) {
  const items = (check.artifacts || []) as Record<string, string>[];
  if (!items.length) return null;
  return (
    <ul className="check-artifacts">
      {items.map((item, index) => (
        <li key={index}>
          {item.data_url?.startsWith('data:image/') && <img src={item.data_url} alt={item.label || item.type || 'Attached by this check'} />}
          <small>{[item.type?.replace('_', ' '), item.label].filter(Boolean).join(': ')}</small>
          {item.text && <p>{item.start_s ? `${item.start_s}s: ` : ''}{item.text}</p>}
        </li>
      ))}
    </ul>
  );
}

/** Say plainly what really ran for this case, so nothing looks like more than it was. */
export function WhatRan({ report }: { report: AnalysisResponse }) {
  const claims = report.claim_analysis;
  const verification = claims?.verification;
  const rows: [string, string, string][] = [];
  if (claims) {
    rows.push(['Local model', 'Named people and places (dslim/bert-base-NER)', claims.entity_model_status === 'complete' ? 'Ran' : 'Did not run']);
    rows.push(['Fixed rules', 'Language, scam signs and link address. Their round scores are set weights, not model output', 'Ran']);
    if (verification?.status === 'complete') {
      (verification.providers || []).forEach(item => rows.push(['Live search', item.name, item.status === 'complete' ? `Ran, ${item.result_count} result(s)` : item.reason || 'Did not run']));
      rows.push(['Local model', 'Compared claims with the sources found', verification.comparison_status === 'complete' ? 'Ran' : verification.comparison_reason || 'Did not run']);
    } else {
      rows.push(['Live search', 'Claim sources', verification?.reason || 'Did not run. Tick the search box to compare claims with sources.']);
    }
  }
  if (report.link_analysis) rows.push(['Local model', 'Link model, reads the host name', report.link_analysis.model_score != null ? `Ran, ${scoreText(report.link_analysis.model_score)} out of 100` : 'Did not run']);
  if (!rows.length) return null;
  return (
    <Section title="What actually ran" kind="observed">
      <div className="table-scroll">
        <table className="table">
          <thead><tr><th>Kind</th><th>What</th><th>Result</th></tr></thead>
          <tbody>{rows.map(([kind, what, result], index) => <tr key={index}><td>{kind}</td><th scope="row">{what}</th><td>{result}</td></tr>)}</tbody>
        </table>
      </div>
    </Section>
  );
}

export function RiskPanel({ risk }: { risk: UnifiedRisk }) {
  return (
    <Section title="What makes up this risk level" kind="estimate" lead="Only checks measured on labelled data are scored. The rest are shown, and can stop a result reading Low.">
      <div className="table-scroll">
        <table className="table">
          <thead><tr><th>Component</th><th>Scored</th><th>Value</th><th>Evidence</th></tr></thead>
          <tbody>
            {risk.components.filter(item => item.status !== 'not_applicable' || item.evidence.length).map(item => (
              <tr key={item.name}>
                <th scope="row">{item.label}</th>
                <td>{item.counted ? `Yes, weight ${item.weight}` : 'No'}</td>
                <td>{item.score != null ? scoreText(item.score) : 'None'}</td>
                <td>
                  {item.evidence.length ? <Lines items={item.evidence.slice(0, 5)} /> : <span>Nothing raised.</span>}
                  {item.note && <small className="fineprint">{item.note}</small>}
                  {item.results_file && <small className="fineprint mono">Measured in {item.results_file}</small>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Section>
  );
}
