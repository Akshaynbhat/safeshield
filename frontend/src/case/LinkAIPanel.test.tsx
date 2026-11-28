import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { LinkAIPanel } from './AnalysisPanels';

afterEach(() => cleanup());

const base = { case_id: 'c1', created_at: '2026-11-29T10:00:00Z', overall_risk: 'inconclusive', summary: '', modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false } as unknown as AnalysisResponse;

describe('AI reading of the page', () => {
  it('shows nothing when it did not run', () => {
    const { container } = render(<LinkAIPanel report={base} />);
    expect(container.textContent).toBe('');
  });

  it('shows a checked phishing reading as shown-not-scored, with its reasons as text', () => {
    const report = { ...base, link_ai: { status: 'complete', verdict: 'phishing', confidence: 0.9, impersonated_brand: 'PayPal', brand_verified: true, holds_low: true,
      reasons: ['The page presents itself as <b>PayPal</b>.'], limitations: [], model: 'nvidia/nemotron' } } as AnalysisResponse;
    render(<LinkAIPanel report={report} />);
    expect(screen.getByText(/Shown, not scored/)).toBeTruthy();
    expect(screen.getByText('Reads as a phishing page')).toBeTruthy();
    expect(screen.getByText(/90% confident/)).toBeTruthy();
    expect(screen.getByText(/Imitates PayPal, and the link is not on its official domains/)).toBeTruthy();
    expect(screen.getByText('The page presents itself as <b>PayPal</b>.')).toBeTruthy();
  });

  it('shows why a claim was set aside', () => {
    const report = { ...base, link_ai: { status: 'complete', verdict: 'unclear', confidence: 0.9, impersonated_brand: 'PayPal', brand_verified: false, holds_low: false,
      reasons: [], limitations: [], note: 'The AI said this imitates PayPal, but the link is on paypal.com, its own domain, so that claim was set aside.' } } as AnalysisResponse;
    render(<LinkAIPanel report={report} />);
    expect(screen.getByText(/its own domain, so that claim was set aside/)).toBeTruthy();
    expect(screen.queryByText(/Imitates PayPal/)).toBeNull();
  });
});
