import { NEUTRAL_TRUST, scoreText, trustScore } from '../lib/format';
import type { AnalysisResponse } from '../types';

/** The number people look for first, with how it was worked out and why it can't be taken as proof. */
export default function TrustPanel({ report }: { report: AnalysisResponse }) {
  const trust = trustScore(report);

  return (
    <section className="trust" aria-label="Scores">
      {trust.score === null ? (
        <div className="trust-none">
          <b>No trust score</b>
          <p>No check reached a result on this content.</p>
        </div>
      ) : (
        <>
          <div className="trust-number">
            <b>{trust.score.toFixed(2)}</b><span>/100</span>
            <p>Trust score</p>
          </div>
          <div className="trust-copy">
            <p className="trust-words">{trust.words}</p>
            <span className="meter-track" aria-hidden="true"><span style={{ width: `${trust.score}%` }} /></span>
            {trust.score > NEUTRAL_TRUST && <p>{report.unified_risk?.trust_note}</p>}
            <p>
              Warning signals checked: {trust.counted.map(item => `${item.name} ${scoreText(item.value)}`).join(', ')}.
              {trust.fromOverallRisk
                ? ' The overall result raised concern for another reason, so the score is lower. See Why it got this result.'
                : trust.capped
                  ? ` Finding no warning doesn't show content is genuine, so the score stops at ${NEUTRAL_TRUST}, which is a neutral midpoint, not a measurement.`
                  : ' The score also weighs any model scores, so it can differ from 100 minus one signal. See What makes up this risk level.'}
            </p>
            <p className="fineprint">An estimate, not proof.</p>
          </div>
        </>
      )}
    </section>
  );
}
