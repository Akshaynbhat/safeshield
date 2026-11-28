import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { isWithheld, PendingCase, ReviewBanner } from './ReviewNotice';

const pending = {
  case_id: 'c1', created_at: '2026-11-28T10:00:00Z', overall_risk: 'inconclusive', summary: 'Awaiting review.', modules: {}, claims: [],
  uncertainties: [], recommended_actions: [], is_replay: false, replay_label: null, unified_risk: null,
  safety_recommendations: [{ id: 'pending-hold', action: "Don't pay yet.", because: 'Not reviewed.', priority: 'advice' }],
  review: { status: 'pending', published: false, final_risk: null, original_risk: null, correction: null, note_to_user: null, reviewed_at: null, version: 0, message: 'Awaiting review. A reviewer checks every result.' },
} as unknown as AnalysisResponse;

describe('review notice', () => {
  it('shows a waiting case without any verdict', () => {
    expect(isWithheld(pending)).toBe(true);
    render(<PendingCase report={pending} />);
    expect(screen.getByText('Not checked by a reviewer yet')).toBeTruthy();
    expect(screen.getByText(/nothing here says whether this is safe or a scam/)).toBeTruthy();
    expect(screen.queryByText(/low|high|critical/i)).toBeNull();
  });

  it('names a correction and keeps the automated level beside it', () => {
    const corrected = { ...pending, overall_risk: 'low', unified_risk: { components: [] },
      review: { ...pending.review!, status: 'corrected', published: true, final_risk: 'low', original_risk: 'high', message: 'A reviewer changed the automated result from High to Low.' } } as unknown as AnalysisResponse;
    expect(isWithheld(corrected)).toBe(false);
    render(<ReviewBanner report={corrected} reviewer={false} />);
    expect(screen.getByText('Reviewed: corrected.')).toBeTruthy();
    expect(screen.getByText('high')).toBeTruthy();
  });
});
