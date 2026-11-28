import { utc } from '../lib/format';
import type { AnalysisResponse, ReviewState } from '../types';

/** True when the server withheld the automated result because no reviewer has decided yet. */
export function isWithheld(report: AnalysisResponse): boolean {
  return Boolean(report.review && !report.review.published && !report.unified_risk);
}

const STATUS_WORDS: Record<string, string> = {
  pending: 'Awaiting review',
  needs_evidence: 'Reviewer needs more information',
  approved: 'Reviewed: kept',
  corrected: 'Reviewed: corrected',
  uncertain: 'Reviewed: inconclusive',
};

export function reviewWords(status: string | null | undefined): string {
  return (status && STATUS_WORDS[status]) || 'Awaiting review';
}

/** What a submitter sees while a case waits: where it stands and advice that holds whatever the result. No verdict. */
export function PendingCase({ report }: { report: AnalysisResponse }) {
  const review = report.review as ReviewState;
  return (
    <section className="pending" aria-label="Awaiting review">
      <p className="plain-kicker">{reviewWords(review.status)}</p>
      <h1>Not checked by a reviewer yet</h1>
      <p className="pending-lead">{review.message}</p>
      <p>Every result is checked by a person before it is shown as a verdict, so nothing here says whether this is safe or a scam.</p>
      {(report.safety_recommendations || []).length > 0 && (
        <ul className="pending-advice">
          {report.safety_recommendations!.map(item => <li key={item.id}><strong>{item.action}</strong> {item.because}</li>)}
        </ul>
      )}
      {(report.extracted_urls || []).length > 0 && (
        <p className="fineprint">Links found in your message, not opened: {report.extracted_urls!.map(url => <span key={url} className="mono">{url} </span>)}</p>
      )}
      <p className="verdict-meta"><span className="mono">{report.case_id}</span><span>Saved {utc(report.created_at)}</span></p>
      <p><a href="#/cases">See your saved cases</a>. This page shows the result once it has been reviewed.</p>
    </section>
  );
}

/** Above a reviewed case: who decided what, and the automated level beside it. Reviewers also see it before review. */
export function ReviewBanner({ report, reviewer }: { report: AnalysisResponse; reviewer: boolean }) {
  const review = report.review;
  if (!review) return null;
  if (!review.published) {
    return (
      <div className="review-banner review-banner-open no-print" role="note">
        <strong>{reviewWords(review.status)}.</strong> Only reviewers can see this automated result; its submitter sees no verdict yet.
        {reviewer && <> <a href={`#/review/${encodeURIComponent(report.case_id)}`}>Review it</a></>}
      </div>
    );
  }
  return (
    <div className={`review-banner review-banner-${review.status}`} role="note">
      <strong>{reviewWords(review.status)}.</strong> {review.message}
      {review.original_risk && review.final_risk !== review.original_risk && (
        <> The automated checks said <span className={`risk risk-${review.original_risk}`}>{review.original_risk}</span>.</>
      )}
      {review.reviewed_at && <span className="fineprint"> Reviewed {utc(review.reviewed_at)}.</span>}
    </div>
  );
}
