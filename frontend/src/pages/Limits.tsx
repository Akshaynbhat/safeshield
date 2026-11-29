type Row = [string, 'partial' | 'built' | 'missing', string, string];

const STATES = { built: 'Built', partial: 'Partial', missing: 'Not built' };

// The figures were measured on the TrustFeed code this was extracted from, at commit 55e03ca. See docs/EVALUATION.md.
const REQUIREMENTS: Row[] = [
  ['SMS and message analysis', 'built', 'Reads pasted text with a scam-message model and rules for six kinds of scam, in English, Hindi and other Indian languages. In testing on 1,691 real Indian messages with unseen wording, 91% of scams read Moderate or above and 4% of genuine messages read High or above. Measured on an earlier version of this code.', 'Only 56 of those messages were scams, an AI assistant labelled them, and the reports date from 2017 to 2023.'],
  ['Email analysis', 'partial', 'An email can be pasted as text, and its links are checked.', 'It does not read email files, headers or the sender, and no accuracy was measured on emails.'],
  ['URL analysis', 'built', 'Reads the whole address, lookalike brands and who runs the domain. Threat feeds, redirects and the page itself are checked if you allow it. By address alone, 61 to 80% of unseen phishing links read High, and under 1% of genuine pages. Measured on an earlier version of this code.', 'On shared platforms, such as a site builder, the address alone says Moderate at most. A short link is reported as one it cannot judge.'],
  ['Safe, Suspicious or Potentially Fraudulent', 'built', 'Every result is one of the three, with a Low, Medium, High or Critical risk level and a score out of 100.', 'A result the checks could not finish is Suspicious, never Safe.'],
  ['Suspicious phrases and URL indicators', 'built', 'Shows each warning sign, the exact words or address part and where it was found.', 'The model part is explained by the sentences it scored high, not word by word.'],
  ['Explainable risk score', 'built', 'A score out of 100 for the message and for a flagged link, what moved it and advice tied to each finding.', 'Neither is the chance that something is a scam. The overall level is not calibrated.'],
  ['Analysis history and dashboard', 'built', 'Every check is saved and listed, with counts on the Overview page.', 'The dashboard reads only the newest 500 cases.'],
  ['Combined text and URL assessment', 'built', 'One level from the message and link checks, with each part shown.', 'The combination is a stated rule, not a fitted probability.'],
  ['Admin feedback', 'missing', 'Nothing yet.', 'Predictions cannot be marked correct or incorrect.'],
  ['False positive and false negative evaluation', 'built', 'Admin > Evaluation runs labelled SMS, email and URL cases through the live checks and shows precision, recall, F1 and confusion matrices; scripts measure the real development split.', 'The labelled cases are invented, so they show behaviour, not accuracy on real traffic.'],
];

function Table({ rows, first }: { rows: Row[]; first: string }) {
  return (
    <div className="table-scroll">
      <table className="table table-limits">
        <thead><tr><th>{first}</th><th>State</th><th>What it does</th><th>What it doesn't do</th></tr></thead>
        <tbody>
          {rows.map(([name, state, does, doesnt]) => (
            <tr key={name}>
              <th scope="row">{name}</th>
              <td><span className={`state state-${state}`}>{STATES[state]}</span></td>
              <td>{does}</td>
              <td>{doesnt}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Limits() {
  return (
    <div className="page">
      <header className="page-head">
        <h1>What it covers and what it misses</h1>
        <p>Problem AI-PS01: AI-Powered Scam, Phishing and Digital Fraud Detection System. The brief is to analyse suspicious messages, emails and URLs so people can identify scams, phishing attempts, fake payment requests and impersonation.</p>
      </header>
      <Table rows={REQUIREMENTS} first="Requirement" />
      <section className="section">
        <header className="section-head"><h2>Rules it holds itself to</h2></header>
        <ul className="lines">
          <li>A result is a signal for a person to review, not proof.</li>
          <li>Finding no warning sign does not show that something is safe.</li>
          <li>An unknown value stays empty with a reason. It's never filled in or shown as zero.</li>
          <li>Invented data is labelled wherever it appears.</li>
          <li>Nothing about what you submit leaves this server unless you tick the box that sends it.</li>
        </ul>
      </section>
    </div>
  );
}
