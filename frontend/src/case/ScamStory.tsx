import type { AnalysisResponse } from '../types';

/**
 * "How this kind of scam usually goes": the usual four steps of the scam the signs point to, with each step this message
 * was actually seen doing marked and quoted. It adds no finding of its own and is shown only when warning signs were
 * found, so a message with none is never turned into a scam story.
 */
export type StageId = 'hook' | 'pressure' | 'ask' | 'loss';
export type Stage = { id: StageId; title: string; usual: string; seen: { why: string; quote: string }[] };

const STAGE_OF_SIGN: Record<string, StageId> = {
  you_won: 'hook', you_won_hindi: 'hook', crypto_giveaway: 'hook', share_to_win: 'hook', job_easy_money: 'hook', job_chat_app: 'hook',
  job_no_checks: 'hook', invest_quick_riches: 'hook', guaranteed_returns: 'hook', unrealistic_rate: 'hook', money_multiplier: 'hook',
  no_risk: 'hook', official_refund_bait: 'hook', relative_in_trouble: 'hook', upi_organisation_name: 'hook', upi_organisation_handle: 'hook',
  account_threat: 'pressure', account_threat_hindi: 'pressure', official_threat: 'pressure', power_cut_hindi: 'pressure',
  fee_with_deadline: 'pressure',
};
// A sign not listed above goes by its category: what is asked for is the "ask" step, a disguise the "hook".
const STAGE_OF_CATEGORY: Record<string, StageId> = {
  credential_request: 'ask', payment_request: 'ask', impersonation: 'hook', giveaway: 'hook', fake_job: 'hook', investment: 'hook',
};

type Story = { name: string; hook: string; pressure: string; ask: string; loss: string };
const STORIES: Record<string, Story> = {
  credential_request: {
    name: 'an account or OTP scam',
    hook: 'A message that looks like it comes from your bank, a delivery company or a government service.',
    pressure: 'A threat or a deadline: the account will be blocked, the KYC expires today, the parcel will be returned.',
    ask: 'An OTP, password, card number or UPI PIN, typed into a link or read out on a call.',
    loss: 'With the code they log in or approve a payment as you, and the money leaves your account within minutes.',
  },
  payment_request: {
    name: 'a fake payment request',
    hook: 'A refund, prize, cashback or "money waiting for you", often from a name that sounds official.',
    pressure: 'A short deadline or a small "fee" that has to be paid first.',
    ask: 'A UPI collect request, a QR code to scan or a PIN to enter, presented as the way to receive the money.',
    loss: 'Approving it sends your money to them. A UPI PIN is only ever needed to send money, never to receive it.',
  },
  impersonation: {
    name: 'an impersonation scam',
    hook: 'Someone posing as a bank, the police, a courier, an electricity board or a relative in trouble.',
    pressure: 'Fear: a blocked account, a power cut tonight, an arrest warrant, a family emergency.',
    ask: 'A payment, a code, or an app installed so they can "help", which gives them control of your phone.',
    loss: 'The payment or the access is used to empty accounts. Real officials never ask for this over a message.',
  },
  giveaway: {
    name: 'a prize or giveaway scam',
    hook: 'You have won a lottery, a phone, a car or crypto you never entered for.',
    pressure: 'Claim it today, or share it with friends before the offer ends.',
    ask: 'A "processing fee", tax or delivery charge, or your bank details to send the prize.',
    loss: 'The fee is taken, then another, and the prize never comes.',
  },
  fake_job: {
    name: 'a fake job or task scam',
    hook: 'Easy money for liking videos, rating hotels or working from home, with no interview.',
    pressure: 'Small early payouts build trust, then a bigger task needs to be finished quickly.',
    ask: 'A registration fee or a "deposit" to unlock your earnings.',
    loss: 'Each deposit is kept and the earnings can never be withdrawn.',
  },
  investment: {
    name: 'an investment scam',
    hook: 'Guaranteed or very high returns, often through a trading group or app.',
    pressure: 'A limited slot, or early profits shown on screen to make you invest more.',
    ask: 'Money sent to a personal account, a UPI ID or a crypto wallet.',
    loss: 'The "profits" are numbers on a fake app. Withdrawals are blocked and the money is gone.',
  },
};
const ORDER = ['credential_request', 'payment_request', 'impersonation', 'giveaway', 'fake_job', 'investment'];

function stageOf(sign: { sign: string; category: string }): StageId {
  return STAGE_OF_SIGN[sign.sign] || STAGE_OF_CATEGORY[sign.category] || 'hook';
}

/** The story the signs point to (the most telling category found), or null when no warning sign was found. */
export function scamStory(report: AnalysisResponse): { name: string; stages: Stage[] } | null {
  const signs = report.scam_analysis?.signs || [];
  if (!signs.length) return null;
  const found = new Set(signs.map(sign => sign.category));
  const key = ORDER.find(category => found.has(category));
  if (!key) return null;
  const story = STORIES[key];
  const titles: Record<StageId, string> = { hook: 'The bait', pressure: 'The pressure', ask: 'The ask', loss: 'What happens next' };
  // Two signs can quote the same words. Each quote is shown once, at the latest step it belongs to (the ask before the bait).
  const placed = new Map<string, StageId>();
  const rank: Record<StageId, number> = { hook: 0, pressure: 1, ask: 2, loss: 3 };
  signs.forEach(sign => {
    const stage = stageOf(sign);
    const before = placed.get(sign.quote);
    if (!before || rank[stage] > rank[before]) placed.set(sign.quote, stage);
  });
  const shown = new Set<string>();
  const stages = (['hook', 'pressure', 'ask', 'loss'] as StageId[]).map(id => ({
    id,
    title: titles[id],
    usual: story[id],
    seen: id === 'loss' ? [] : signs
      .filter(sign => stageOf(sign) === id && placed.get(sign.quote) === id && !shown.has(sign.quote) && shown.add(sign.quote))
      .map(sign => ({ why: sign.why, quote: sign.quote })),
  }));
  return { name: story.name, stages };
}

export default function ScamStory({ report }: { report: AnalysisResponse }) {
  const story = scamStory(report);
  if (!story) return null;
  return (
    <section className="story" aria-labelledby="story-heading">
      <h2 id="story-heading">How {story.name} usually goes</h2>
      <p className="story-note">The usual steps of this kind of scam. Steps marked <b>Seen here</b> are what this message did; the others are what usually comes next. It's a typical pattern, not a prediction.</p>
      <ol className="story-steps">
        {story.stages.map((stage, index) => (
          <li key={stage.id} className={`story-step${stage.seen.length ? ' is-seen' : ''}`}>
            <span className="story-number" aria-hidden="true">{index + 1}</span>
            <h3>{stage.title}{stage.seen.length ? <em className="story-seen">Seen here</em> : null}</h3>
            <p>{stage.usual}</p>
            {stage.seen.length > 0 && (
              <ul>{stage.seen.slice(0, 2).map(item => <li key={`${item.quote}-${item.why}`}><mark>“{item.quote}”</mark></li>)}</ul>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}
