import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import { parseRoute } from '../lib/route';
import type { AnalysisResponse } from '../types';
import { BarList } from '../ui/charts';
import { AssessmentPanel, FeedbackPanel, VerifiedCorrection } from './ResultPanels';

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const report = {
  case_id: 'c1', created_at: '2026-11-28T10:00:00Z', overall_risk: 'high', classification: 'potentially_fraudulent', summary: 'Warning signs.',
  modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false, replay_label: null,
  scam_analysis: { assessment: 'warning_signs_found', signs: [{ sign: 's', category: 'credential_request', strength: 'strong', why: 'Asks for a code.', quote: 'share the OTP' }], score_basis: 'rule_points', model_reason: 'Not downloaded.', limitations: [] },
  final_assessment: {
    classification: 'potentially_fraudulent', risk_level: 'high', risk_score: 0.7, fusion_level: 'high', explanation: 'Potentially fraudulent: strong warning signs were found.',
    evidence: [], uncertainty: ['Who sent it is unknown.'], steps: [{ stage: 'Risk fusion', outcome: 'Measured checks give high.', changed_level: false }],
    secondary: { triggered: false, triggers: [], checks: [], findings: [], resolution: null }, model_version: 'm1',
  },
  review: null,
} as unknown as AnalysisResponse;

describe('result panels', () => {
  it('labels the AI result and shows each component apart', () => {
    render(<AssessmentPanel report={report} />);
    expect(screen.getByText(/AI-generated result/)).toBeTruthy();
    expect(screen.getByText('Potentially fraudulent')).toBeTruthy();
    expect(screen.getByText(/Score 70 \/ 100/)).toBeTruthy();
    expect(screen.getByText(/Not applicable: this service checks typed text and links only/)).toBeTruthy();
    expect(screen.getByText(/Only the rules read the wording/)).toBeTruthy();
  });

  it('shows an administrator decision separately, and nothing when there is none', () => {
    const { container } = render(<VerifiedCorrection report={report} />);
    expect(container.textContent).toBe('');
    cleanup();
    const verified = { ...report, review: { status: 'corrected', published: true, final_classification: 'likely_safe', final_risk: 'low', original_risk: 'high', message: 'An administrator verified a different result.', reviewed_at: '2026-11-28T11:00:00Z' } } as unknown as AnalysisResponse;
    render(<VerifiedCorrection report={verified} />);
    expect(screen.getByText('Administrator-verified correction')).toBeTruthy();
    expect(screen.getByText('Likely safe')).toBeTruthy();
    expect(screen.getByText(/kept as it was/)).toBeTruthy();
  });

  it('sends feedback for verification and says it changes nothing', async () => {
    vi.spyOn(api, 'getMyFeedback').mockResolvedValue({ feedback: null });
    const give = vi.spyOn(api, 'giveFeedback').mockResolvedValue({ feedback: {
      id: 'f1', case_id: 'c1', verdict: 'incorrect', suggested_classification: 'likely_safe', explanation: null, evidence: null, created_at: '2026-11-28T10:00:00Z',
      status: 'PENDING_REVIEW', status_label: 'Pending administrator review', info_requested: false, verified_classification: null, messages: [],
      note: "Your feedback is sent to an administrator for verification. It doesn't change this result or the model.",
    } });
    render(<FeedbackPanel report={report} signedIn />);
    fireEvent.click(await screen.findByText('This result is incorrect'));
    const choices = Array.from(screen.getByRole('combobox').querySelectorAll('option')).map(option => option.textContent);
    expect(choices).not.toContain('Potentially fraudulent');
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'likely_safe' } });
    fireEvent.click(screen.getByText('Send for verification'));
    await waitFor(() => expect(screen.getByText('Pending administrator review')).toBeTruthy());
    expect(give).toHaveBeenCalledWith('c1', expect.objectContaining({ verdict: 'incorrect', suggested_classification: 'likely_safe' }));
    expect(screen.getByText(/doesn't change this result or the model/)).toBeTruthy();
  });

  it('asks a signed-out visitor to sign in instead of offering feedback', () => {
    render(<FeedbackPanel report={report} signedIn={false} />);
    expect(screen.getByText(/Sign in to give feedback/)).toBeTruthy();
    expect(screen.queryByText('This result is correct')).toBeNull();
  });
});

describe('charts and routes', () => {
  it('labels every bar with its name and count, largest first', () => {
    render(<BarList title="Risk level" data={{ low: 2, high: 5, moderate: 0 }} />);
    const items = screen.getAllByRole('listitem').map(item => item.textContent);
    expect(items).toEqual(['high5', 'low2']);
  });

  it('routes the dashboards', () => {
    expect(parseRoute('#/results')).toEqual({ page: 'results' });
    expect(parseRoute('#/admin')).toEqual({ page: 'admin', section: '', caseId: '' });
    expect(parseRoute('#/admin/feedback')).toEqual({ page: 'admin', section: 'feedback', caseId: '' });
    expect(parseRoute('#/admin/case/abc')).toEqual({ page: 'admin', section: 'case', caseId: 'abc' });
  });
});
