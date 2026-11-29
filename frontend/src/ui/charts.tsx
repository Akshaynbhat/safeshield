import { useState } from 'react';
import type { Classification, FeedbackStatus } from '../types';

/** Words for the stored codes, shared by the dashboards. */
export const CLASS_WORDS: Record<Classification, string> = {
  likely_safe: 'Safe',
  suspicious: 'Suspicious',
  potentially_fraudulent: 'Potentially fraudulent',
  // Older results only: three classes since 29 November 2026, and one that can't be called safe is Suspicious.
  inconclusive: 'Suspicious',
};
// The risk colours of the design system, so a classification looks like its level everywhere.
export const CLASS_TONE: Record<Classification, string> = {
  likely_safe: 'low',
  suspicious: 'moderate',
  potentially_fraudulent: 'high',
  inconclusive: 'moderate',
};
/** The three classes the brief names, for filters and pickers. */
export const THREE_CLASSES = ['likely_safe', 'suspicious', 'potentially_fraudulent'] as const;
export const FEEDBACK_WORDS: Record<string, string> = {
  not_submitted: 'Not submitted',
  PENDING_REVIEW: 'Pending review',
  UNDER_REVIEW: 'Under review',
  APPROVED: 'Approved',
  REJECTED: 'Rejected',
  UNCERTAIN: 'Uncertain',
  TRAINING_APPROVED: 'Training approved',
  EVALUATION_LOCKED: 'Evaluation locked',
};
/** What a user is told: training decisions aren't theirs to see. */
export const USER_FEEDBACK_WORDS: Record<string, string> = {
  ...FEEDBACK_WORDS,
  APPROVED: 'Verified',
  TRAINING_APPROVED: 'Verified',
  EVALUATION_LOCKED: 'Verified',
};
export const TYPE_WORDS: Record<string, string> = { text: 'Text', url: 'URL', text_and_url: 'Text and URL', replay: 'Replay', image: 'Image', other: 'Other' };
export const FEEDBACK_STATUSES: (FeedbackStatus | 'not_submitted')[] = ['not_submitted', 'PENDING_REVIEW', 'UNDER_REVIEW', 'APPROVED', 'REJECTED', 'UNCERTAIN', 'TRAINING_APPROVED', 'EVALUATION_LOCKED'];

export function words(map: Record<string, string>, key: string | null | undefined): string {
  if (!key) return '–';
  return map[key] || key.replaceAll('_', ' ');
}

/** Horizontal bars, one per category, each labelled with its name and count. Colour adds nothing a reader needs. */
export function BarList({ title, data, labels, tones, empty = 'Nothing yet.' }: {
  title: string; data: Record<string, number>; labels?: Record<string, string>; tones?: Record<string, string>; empty?: string;
}) {
  const entries = Object.entries(data).filter(([, value]) => value > 0).sort((a, b) => b[1] - a[1]);
  const largest = Math.max(1, ...entries.map(([, value]) => value));
  const total = entries.reduce((sum, [, value]) => sum + value, 0);
  return (
    <figure className="chart">
      <figcaption>{title}</figcaption>
      {entries.length ? (
        <ol className="bars">
          {entries.map(([key, value]) => (
            <li key={key} title={`${words(labels || {}, key)}: ${value} (${Math.round((value / total) * 100)}%)`}>
              <span className="bar-label">{words(labels || {}, key)}</span>
              <span className="bar-track" aria-hidden="true">
                <span className={`bar-fill${tones?.[key] ? ` tone-${tones[key]}` : ''}`} style={{ width: `${Math.max(2, (value / largest) * 100)}%` }} />
              </span>
              <b className="bar-value">{value}</b>
            </li>
          ))}
        </ol>
      ) : <p className="fineprint">{empty}</p>}
    </figure>
  );
}

/** Submissions per day: one column per day, a tooltip on hover or focus, and the busiest day labelled. */
export function DayColumns({ title, data }: { title: string; data: { date: string; count: number }[] }) {
  const [active, setActive] = useState<number | null>(null);
  const largest = Math.max(1, ...data.map(item => item.count));
  const total = data.reduce((sum, item) => sum + item.count, 0);
  const width = 600;
  const height = 120;
  const step = width / Math.max(1, data.length);
  const gap = Math.min(4, step * 0.25);
  const shown = active === null ? null : data[active];
  return (
    <figure className="chart chart-days">
      <figcaption>{title} <span className="fineprint">{total} in {data.length} days</span></figcaption>
      <svg viewBox={`0 0 ${width} ${height + 18}`} role="img" aria-label={`${title}: ${total} submissions over ${data.length} days, at most ${largest} in a day`} onMouseLeave={() => setActive(null)}>
        <line x1="0" x2={width} y1={height} y2={height} className="chart-axis" />
        {data.map((item, index) => {
          const barHeight = item.count ? Math.max(3, (item.count / largest) * (height - 8)) : 0;
          return (
            <g key={item.date} onMouseEnter={() => setActive(index)} onFocus={() => setActive(index)} onBlur={() => setActive(null)} tabIndex={item.count ? 0 : -1}>
              <rect x={index * step} y={0} width={step} height={height} fill="transparent" />
              {barHeight > 0 && <rect x={index * step + gap / 2} y={height - barHeight} width={Math.max(1, step - gap)} height={barHeight} rx={Math.min(4, (step - gap) / 2)} className={`chart-column${active === index ? ' is-active' : ''}`} />}
            </g>
          );
        })}
        <text x="0" y={height + 14} className="chart-tick">{data[0]?.date.slice(5)}</text>
        <text x={width} y={height + 14} className="chart-tick" textAnchor="end">{data[data.length - 1]?.date.slice(5)}</text>
      </svg>
      <p className="chart-readout" aria-live="polite">{shown ? `${shown.date}: ${shown.count} submission${shown.count === 1 ? '' : 's'}` : 'Point at a day to see its count.'}</p>
      <details className="chart-table"><summary>Table</summary>
        <table className="table"><thead><tr><th>Day</th><th>Submissions</th></tr></thead>
          <tbody>{data.filter(item => item.count).map(item => <tr key={item.date}><td>{item.date}</td><td>{item.count}</td></tr>)}</tbody></table>
      </details>
    </figure>
  );
}

export function Card({ value, label, tone }: { value: number | string; label: string; tone?: string }) {
  return <div className={`stat-card${tone ? ` stat-${tone}` : ''}`}><b>{value}</b><span>{label}</span></div>;
}

/** Page through server-side results without reloading the page. */
export function Pager({ page, pages, total, onPage }: { page: number; pages: number; total: number; onPage: (page: number) => void }) {
  return (
    <nav className="pager" aria-label="Pages">
      <button type="button" className="button button-small" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      <span>Page {page} of {pages} · {total} result{total === 1 ? '' : 's'}</span>
      <button type="button" className="button button-small" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
    </nav>
  );
}

/** A sortable column header. */
export function SortHeader({ label, field, sort, order, onSort }: {
  label: string; field: string; sort: string; order: string; onSort: (field: string) => void;
}) {
  const current = sort === field;
  return (
    <th aria-sort={current ? (order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="sort-button" onClick={() => onSort(field)}>{label}{current ? (order === 'asc' ? ' ↑' : ' ↓') : ''}</button>
    </th>
  );
}
